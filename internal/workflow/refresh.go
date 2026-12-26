package workflow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// Refresher returns only the requested commands from the current invocation.
type Refresher interface {
	Targets(selection device.Selector, parent *ledger.Ledger) ([]device.Device, error)
	Refresh(ctx context.Context, hosts []netip.Addr, dims []evidence.Dimension, events CollectionEvents) (CollectResult, error)
	Dimensions(platform string) []evidence.Dimension
	Commands(d device.Device, dim evidence.Dimension) []string
	Source() Source
}

// RefreshRequest selects what to collect again.
type RefreshRequest struct {
	// Devices are devices of the view to refresh.
	Devices []*swtele.Device
	// Dims are the dimensions the analysis reads; empty means all.
	Dims []evidence.Dimension
	// MaxAge skips devices whose Dims were all collected within MaxAge;
	// zero refreshes every device.
	MaxAge time.Duration
	// Configs, when set, are overlaid on the refreshed devices.
	Configs Configs
	// Inventory allows a new observation when the parent raw input cannot be verified.
	// In that case no parent replies are used to construct the replacement.
	Inventory bool
	// Events observe the device sessions actually scheduled by the refresher.
	Events CollectionEvents
}

// RefreshResult reports a refresh.
type RefreshResult struct {
	// Batch is the new batch, "" when every device was fresh enough.
	Batch     string   `json:"batch,omitempty"`
	Refreshed []string `json:"refreshed,omitempty"`
	Fresh     []string `json:"fresh,omitempty"`
	Failed    []string `json:"failed,omitempty"`
	Partial   []string `json:"partial,omitempty"`
	// Current contains only values observed or authorized for reuse by this query.
	Current  []*swtele.Device `json:"-"`
	Receipts []cache.Receipt  `json:"receipts,omitempty"`
}

// ErrNoRefresher reports a refresh without online collection.
var ErrNoRefresher = errors.New("workflow: refresh needs online collection (inventory and credentials)")

// ErrNoSource reports a device whose parent batch input cannot be verified.
var ErrNoSource = errors.New("workflow: cannot verify the parent capture")

// freshEnough requires an actual observation time for every requested
// dimension. An old batch without dimension times can still be refreshed.
func freshEnough(d *swtele.Device, dims []evidence.Dimension, maxAge time.Duration, now time.Time) bool {
	if maxAge <= 0 || len(dims) == 0 || !d.Coverage.Complete(dims...) {
		return false
	}
	for _, dim := range dims {
		at := d.Collected[dim]
		if at.IsZero() || at.After(now) || now.Sub(at) > maxAge {
			return false
		}
		if dr, ok := d.Acquisition[dim]; ok && !reusableDimension(dr, maxAge, now) {
			return false
		}
	}
	return true
}

// A decoder's dimension time cannot make an older command fresh. Never
// upgrade historical fallback evidence to a successful cache hit.
func reusableDimension(dr cache.DimensionReceipt, maxAge time.Duration, now time.Time) bool {
	validTime := func(at time.Time) bool {
		return !at.IsZero() && !at.After(now) && now.Sub(at) <= maxAge
	}
	if !dr.Status.Complete() || !validTime(dr.ObservedAt) || dr.Source == cache.SourceFallback || dr.Source == cache.SourceUnavailable {
		return false
	}
	for _, cmd := range dr.Commands {
		if cmd.Source == cache.SourceFallback || cmd.Source == cache.SourceUnavailable || cmd.Failure != "" || !cmd.Digest.Valid() || !validTime(cmd.ObservedAt) {
			return false
		}
	}
	return true
}

func reusableReceipt(rc *cache.Receipt, d *swtele.Device, dims []evidence.Dimension, maxAge time.Duration, now time.Time) bool {
	if rc == nil {
		return true
	}
	if !receiptMatches(rc, d) {
		return false
	}
	for _, dr := range rc.Dimensions {
		if slices.Contains(dims, dr.Dimension) && !reusableDimension(dr, maxAge, now) {
			return false
		}
	}
	return true
}

// Live builds a query view exclusively from this invocation. Historical batches
// and configuration overlays cannot supply missing runtime observations.
func (a *App) Live(ctx context.Context, devices []*swtele.Device, dims []evidence.Dimension) (*View, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if slices.Contains(devices, nil) {
		return nil, fmt.Errorf("%w: missing target", ErrNoCaptures)
	}
	if a.Refresher == nil {
		return nil, ErrNoRefresher
	}
	hosts := make([]netip.Addr, 0, len(devices))
	targets := make(map[netip.Addr]*swtele.Device, len(devices))
	for _, d := range devices {
		h := d.Identity.Mgmt
		hosts = append(hosts, h)
		targets[h] = d
	}
	cr, err := a.Refresher.Refresh(ctx, hosts, dims, CollectionEvents{})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil && len(cr.Captures) == 0 {
		return nil, err
	}
	if checkErr := cr.checkRefresh(hosts); checkErr != nil {
		return nil, errors.Join(err, checkErr)
	}
	var failures []error
	if err != nil {
		failures = append(failures, err)
	}
	current := make([]*swtele.Device, 0, len(hosts))
	receipts := receiptIndex(cr.Receipts)
	for _, c := range cr.Captures {
		target := targets[c.Host]
		r := a.decodeCapture(ctx, onlineInput(capture.Capture{}, c), nil, &swtele.Device{Identity: target.Identity})
		if r.err != nil {
			failures = append(failures, fmt.Errorf("workflow: live capture %s: %w", c.Host, r.err))
			continue
		}
		rc := receipts[c.Host]
		complete := rc == nil || admitsCapture(rc, r.dev) && parsedReceipt(rc, r.dev)
		applicable := slices.DeleteFunc(slices.Clone(a.QueryDimensions(target, dims)), func(dim evidence.Dimension) bool {
			return dim == swtele.DimConfig
		})
		if !complete || len(applicable) == 0 || !r.dev.Coverage.Complete(applicable...) {
			failures = append(failures, fmt.Errorf("workflow: incomplete live coverage for %s", c.Host))
			continue
		}
		current = append(current, r.dev)
	}
	if len(cr.Failed) > 0 {
		failures = append(failures, fmt.Errorf("workflow: missing live captures for %v", cr.Failed))
	}
	if len(current) == 0 {
		return nil, errors.Join(append(failures, ErrNoCaptures)...)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return publishedView(ledger.Manifest{Batch: "live", At: a.now()}, nil, current), errors.Join(failures...)
}

// Refresh collects req.Dims of the stale req.Devices again and saves the
// view's batch with those devices replaced as a new batch derived from
// it. It returns the new view (v itself when nothing was stale).
func (a *App) Refresh(ctx context.Context, v *View, req RefreshRequest) (RefreshResult, *View, error) {
	var res RefreshResult
	if err := ctx.Err(); err != nil {
		return res, v, err
	}
	if v == nil || v.Ledger == nil {
		return res, v, fmt.Errorf("%w: missing parent view", ErrNoCaptures)
	}
	if slices.Contains(req.Devices, nil) {
		return res, v, fmt.Errorf("%w: missing target", ErrNoCaptures)
	}
	stale := a.staleDevices(v, req, &res)
	if len(stale) == 0 {
		return res, v, nil
	}
	if a.Refresher == nil {
		return res, v, ErrNoRefresher
	}
	hosts, bases, missing := a.refreshInputs(ctx, v, stale, req.Inventory)
	res.Failed = missing
	if err := ctx.Err(); err != nil {
		return res, v, fmt.Errorf("workflow: %w", err)
	}
	if len(hosts) == 0 {
		return res, v, fmt.Errorf("%w: %w", ErrNoCaptures, ErrNoSource)
	}
	cr, err := a.Refresher.Refresh(ctx, hosts, req.Dims, req.Events)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = cr.checkRefresh(hosts)
	}
	res.Failed = append(res.Failed, cr.Failed...)
	res.Partial = append(res.Partial, cr.Partial...)
	res.Receipts = append(res.Receipts, cr.Receipts...)
	if err != nil {
		return res, v, fmt.Errorf("workflow: %w", err)
	}
	results, inputs := a.decodeRound(ctx, v, req, bases, cr.Captures, &res)
	if err := ctx.Err(); err != nil {
		return res, v, err
	}
	slices.Sort(res.Failed)
	res.Failed = slices.Compact(res.Failed)
	slices.Sort(res.Partial)
	res.Partial = slices.Compact(res.Partial)
	if len(results) == 0 && len(res.Current) > 0 {
		return res, v, nil
	}
	source := v.Manifest.Source
	if source == "" {
		source = a.Refresher.Source().Name()
	}
	m := ledger.Manifest{Receipts: res.Receipts, Source: source, Parent: v.Manifest.Batch, Failed: res.Failed, Partial: slices.Clone(res.Partial), Refreshed: &ledger.Refreshed{Dims: req.Dims}}
	out, err := a.publish(ctx, v.latestAtOpen, m, results, inputs, v)
	res.recordPublication(out.Manifest)
	if err != nil {
		if out.view != nil {
			return res, out.view, err
		}
		return res, v, err
	}
	if v.withPrev && v.Ledger.Batch != "" {
		out.view.Prev, out.view.previous, out.view.withPrev = v.Ledger, v, true
	}
	return res, out.view, nil
}

func (res *RefreshResult) recordPublication(m ledger.Manifest) {
	res.Batch = m.Batch
	for i, rc := range res.Receipts {
		if rc.Source == cache.SourceCollected {
			_, ok := slices.BinarySearch(m.Devices, rc.Device.Mgmt.String())
			_, failed := slices.BinarySearch(res.Failed, rc.Device.Mgmt.String())
			res.Receipts[i].Stored = ok && m.Batch != "" && !failed
		}
	}
}

func (a *App) staleDevices(v *View, req RefreshRequest, res *RefreshResult) []*swtele.Device {
	var stale []*swtele.Device
	now := a.now()
	previousReceipts := receiptIndex(v.Manifest.Receipts)
	unresolved := make(map[string]bool, len(v.Manifest.Failed))
	for _, host := range v.Manifest.Failed {
		unresolved[host] = true
	}
	for _, d := range req.Devices {
		dims := a.QueryDimensions(d, req.Dims)
		if !a.superseded(d) && !unresolved[d.Identity.Mgmt.String()] && freshEnough(d, dims, req.MaxAge, now) && reusableReceipt(previousReceipts[d.Identity.Mgmt], d, dims, req.MaxAge, now) {
			res.Fresh = append(res.Fresh, d.Name())
			res.Current = append(res.Current, d)
			res.Receipts = append(res.Receipts, StoredReceipt(d, cache.SourceReused, dims))
		} else {
			stale = append(stale, d)
		}
	}
	return stale
}

func (a *App) decodeRound(ctx context.Context, v *View, req RefreshRequest, bases map[netip.Addr]capture.Capture, captures []capture.Capture, res *RefreshResult) ([]decoded, []capture.Capture) {
	results := make([]decoded, 0, len(captures))
	inputs := make([]capture.Capture, 0, len(captures))
	rcByHost := receiptIndex(res.Receipts)
	for _, fresh := range captures {
		h := fresh.Host
		base := bases[h]
		parent := v.Ledger.ByMgmt(h)
		if a.superseded(parent) {
			parent = nil
			base = capture.Capture{}
		}
		rc := rcByHost[h]
		full, current, c := a.decodeRefresh(ctx, parent, base, fresh, req, rc)
		if full.err != nil {
			if rc != nil && rc.Failure == "" {
				rc.Failure = failure.CodeIncomplete
			}
			res.Failed = append(res.Failed, h.String())
			continue
		}
		res.Current = append(res.Current, current)
		dims := a.QueryDimensions(current, req.Dims)
		covered := current.Coverage.Complete(dims...)
		if rc != nil && rc.Failure != "" {
			covered = false
		}
		if !covered {
			res.Partial = append(res.Partial, h.String())
		}
		results = append(results, full)
		inputs = append(inputs, c)
		res.Refreshed = append(res.Refreshed, full.dev.Name())
	}
	return results, inputs
}

func (a *App) refreshInputs(ctx context.Context, v *View, stale []*swtele.Device, allowNew bool) ([]netip.Addr, map[netip.Addr]capture.Capture, []string) {
	var failed []string
	sources := a.parentSources(v.Manifest.Source, a.Refresher.Source())
	var hosts []netip.Addr
	bases := map[netip.Addr]capture.Capture{}
	for _, d := range stale {
		h := d.Identity.Mgmt
		if parent := v.Ledger.ByMgmt(h); parent == nil || a.superseded(parent) || !parent.SameObservation(d.Identity) {
			bases[h] = capture.Capture{}
			hosts = append(hosts, h)
		} else if c, ok := a.parentInput(ctx, d, v.Manifest.Inputs[h.String()], sources); ok {
			bases[h] = c
			hosts = append(hosts, h)
		} else if allowNew {
			bases[h] = capture.Capture{}
			hosts = append(hosts, h)
		} else {
			failed = append(failed, h.String())
		}
	}
	return hosts, bases, failed
}

// decodeRefresh proves that this invocation supplied one of the requested
// dimensions before decoding it alongside the preserved parent outputs.
func (a *App) decodeRefresh(ctx context.Context, parent *swtele.Device, base, fresh capture.Capture, req RefreshRequest, rc *cache.Receipt) (decoded, *swtele.Device, capture.Capture) {
	var identity *swtele.Device
	if parent != nil {
		identity = &swtele.Device{Identity: parent.Identity}
	}
	r := a.decodeCapture(ctx, onlineInput(capture.Capture{}, fresh), nil, identity)
	if r.err != nil {
		return r, nil, capture.Capture{}
	}
	if !admitsCapture(rc, r.dev) || !observed(r.dev, req.Dims) {
		return decoded{host: fresh.Host, err: ErrNoCaptures}, nil, capture.Capture{}
	}
	c := onlineInput(base, fresh)
	full := a.decodeCapture(ctx, c, req.Configs, parent)
	if full.err == nil {
		retainForwarding(full.dev, parent, r.dev, rc)
	}
	if full.err == nil && rc != nil {
		var previous map[evidence.Dimension]cache.DimensionReceipt
		if parent != nil && !base.Empty() {
			previous = parent.Acquisition
		}
		a.refreshAcquisition(full.dev, r.dev, previous, rc, c, fresh)
	}
	return full, r.dev, c
}

// ForDevices restricts both the model and topology used by a query to its evidence.
func (v *View) ForDevices(devs []*swtele.Device, inventory []device.Device) *View {
	l, known := v.Ledger.Scope(devs, inventory)
	out := *v
	out.Ledger, out.Graph = l, topology.Build(l)
	out.Graph.MarkUnobserved(known)
	return &out
}

// Transient holds observation times when an acquisition could not publish a ledger batch.
func (v *View) Transient(devs []*swtele.Device) *View {
	var at time.Time
	for _, d := range devs {
		if d.Observed.After(at) {
			at = d.Observed
		}
	}
	l := ledger.New("", at, devs)
	return &View{Manifest: ledger.Manifest{ObservationSkew: v.Manifest.ObservationSkew, TrunkLimit: v.Manifest.TrunkLimit}, Ledger: l, Graph: topology.Build(l), Prev: v.Ledger, previous: v, withPrev: v.withPrev, latestAtOpen: v.latestAtOpen}
}
