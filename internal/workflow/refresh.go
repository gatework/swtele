package workflow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// MaxQueryRefresh limits analysis commands. Full collections have separate scheduling.
const MaxQueryRefresh = 50

// ErrRefreshLimit is returned before opening any device session.
var ErrRefreshLimit = errors.New("workflow: too many devices for query refresh")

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
	// Fleet permits an explicit local operator collection beyond the query budget.
	Fleet bool
	// ExplicitDimensions records unsupported requested dimensions as gaps.
	// Analysis commands may instead declare platform-specific alternatives.
	ExplicitDimensions bool
	// StrictReuse requires per-command proof as in PendingDimensions, while
	// still allowing platform-specific analysis to omit unsupported probes.
	StrictReuse bool
	pending     map[netip.Addr][]evidence.Dimension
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
	CollectionID     string       `json:"collection_id,omitempty"`
	ProjectionStatus string       `json:"projection_status,omitempty"`
	Import           ImportResult `json:"-"`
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
func freshEnough(d *swtele.Device, dims []evidence.Dimension, maxAge time.Duration, now time.Time, legacy bool) bool {
	if maxAge <= 0 || len(dims) == 0 || !d.Coverage.Complete(dims...) {
		return false
	}
	for _, dim := range dims {
		at := d.Collected[dim]
		if at.IsZero() || at.After(now) || now.Sub(at) > maxAge {
			return false
		}
		dr, found := d.Acquisition[dim]
		if !found && legacy {
			continue
		}
		if dr.Dimension != dim || !dr.ObservedAt.Equal(at) || !reusableDimension(dr, maxAge, now) {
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
	return verifiableDimension(dr) && validTime(dr.ObservedAt) && !slices.ContainsFunc(dr.Commands, func(cmd cache.CommandReceipt) bool {
		return !validTime(cmd.ObservedAt)
	})
}

func reusableReceipt(rc *cache.Receipt, d *swtele.Device, dims []evidence.Dimension) bool {
	if rc == nil {
		return true
	}
	if !receiptMatches(rc, d) {
		return false
	}
	for _, dr := range rc.Dimensions {
		if slices.Contains(dims, dr.Dimension) && !SameObservation(dr, d.Acquisition[dr.Dimension]) {
			return false
		}
	}
	return true
}

// AcceptRuntime reconciles transport receipts with the vendor decoder. A
// successful shell command alone does not establish decoded coverage.
func AcceptRuntime(f *cache.Freshness, dev *swtele.Device, mode cache.Mode, now time.Time) (bool, bool) {
	if f.Receipt == nil {
		if f.Failure == "" {
			f.Failure = failure.CodeProtocol
		}
		f.Refreshed = false
		return false, false
	}
	if ledger.IdentityConflict(*f.Receipt) || dev != nil && (!dev.SameObservation(f.Device) || !dev.SameObservation(f.Receipt.Device)) {
		f.Failure, f.Refreshed = failure.CodeDrifted, false
		return false, false
	}
	usable, complete, observed := false, true, false
	for i := range f.Receipt.Dimensions {
		dr := &f.Receipt.Dimensions[i]
		if dev != nil {
			dr.Status = dev.ObserveAcquisition(*dr)
		}
		usable = usable || dr.Status.Usable()
		observed = observed || runtimeObserved(*dr, mode, now)
		if !dr.Status.Complete() || dr.ObservedAt.IsZero() || dr.ObservedAt.After(now) {
			complete = false
			if !slices.Contains(f.Stale, dr.Dimension) {
				f.Stale = append(f.Stale, dr.Dimension)
			}
		}
	}
	// NetOps owns age, retry and evidence selection. In auto, a failed
	// attempt can coexist with a complete chosen capture. Keep both facts.
	accepted := dev != nil && usable && (mode == cache.ModeOffline || observed)
	if (!accepted || !complete) && f.Failure == "" {
		f.Failure = failure.CodeIncomplete
	}
	if f.Failure != "" {
		f.Refreshed = false
	}
	return accepted, accepted && complete && (mode != cache.ModeLive || f.Failure == "")
}

// A partial dimension can still supply an observation if one of its
// component commands succeeded. Version also carries separate decoded facts.
func runtimeObserved(d cache.DimensionReceipt, mode cache.Mode, now time.Time) bool {
	if !d.Status.Usable() || d.ObservedAt.IsZero() || d.ObservedAt.After(now) || mode == cache.ModeLive && d.Source != cache.SourceCollected {
		return false
	}
	if d.Status.Complete() {
		return true
	}
	if len(d.Commands) <= 1 && d.Dimension != swtele.DimVersion {
		return false
	}
	return slices.ContainsFunc(d.Commands, func(c cache.CommandReceipt) bool {
		return (mode != cache.ModeLive || c.Source == cache.SourceCollected) && c.Failure == "" && !c.ObservedAt.IsZero() && !c.ObservedAt.After(now)
	})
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
	if len(devices) > MaxQueryRefresh {
		return nil, ErrRefreshLimit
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
		if rc == nil || !admitsCapture(rc, r.dev) {
			failures = append(failures, failure.New(failure.CodeProtocol, "live receipt"))
			continue
		}
		f := cache.Freshness{Device: rc.Device, Receipt: rc, Failure: rc.Failure}
		accepted, complete := AcceptRuntime(&f, r.dev, cache.ModeLive, a.now())
		applicable := slices.DeleteFunc(slices.Clone(a.QueryDimensions(target, dims)), func(dim evidence.Dimension) bool {
			return dim == swtele.DimConfig
		})
		if !complete || len(applicable) == 0 || !r.dev.Coverage.Complete(applicable...) {
			failures = append(failures, failure.New(failure.CodeIncomplete, "live coverage"))
		}
		if accepted && len(applicable) > 0 && observed(r.dev, applicable) {
			current = append(current, r.dev)
		}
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

func (req RefreshRequest) validate(ctx context.Context, v *View) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if v == nil || v.Ledger == nil {
		return fmt.Errorf("%w: missing parent view", ErrNoCaptures)
	}
	seen := make(map[netip.Addr]bool, len(req.Devices))
	for _, d := range req.Devices {
		if err := ctx.Err(); err != nil {
			return err
		}
		if d == nil {
			return fmt.Errorf("%w: missing target", ErrNoCaptures)
		}
		h := d.Identity.Mgmt.Unmap()
		if seen[h] {
			return failure.New(failure.CodeProtocol, "refresh").Because("duplicate_target")
		}
		seen[h] = true
	}
	return nil
}

// Refresh collects req.Dims of the stale req.Devices again and saves the
// view's batch with those devices replaced as a new batch derived from
// it. It returns the new view (v itself when nothing was stale).
func (a *App) Refresh(ctx context.Context, v *View, req RefreshRequest) (res RefreshResult, next *View, err error) {
	if err := req.validate(ctx, v); err != nil {
		return res, v, err
	}
	req.pending = a.pendingDimensions(v, req)
	stale := a.staleDevices(v, req, &res)
	if len(stale) == 0 {
		a.markUnsupported(req, &res)
		return res, v, nil
	}
	if a.Refresher == nil {
		return res, v, ErrNoRefresher
	}
	if !req.Fleet && len(stale) > MaxQueryRefresh {
		return res, v, ErrRefreshLimit
	}
	// A query can touch a large parent per target. Release each group of
	// parents and current captures after staging, then publish just once.
	pub := collectionBatch{app: a}
	if a.StageInputs != nil {
		pub.stage, err = a.StageInputs(ctx)
		if err != nil {
			return res, v, err
		}
		defer func() { err = pub.closeStage(res.Batch, err) }()
	}
	if err := pub.refreshGroups(ctx, v, req, stale, &res); err != nil {
		return res, v, err
	}
	a.markUnsupported(req, &res)
	slices.Sort(res.Failed)
	res.Failed = slices.Compact(res.Failed)
	slices.Sort(res.Partial)
	res.Partial = slices.Compact(res.Partial)
	if len(pub.results) == 0 && len(res.Current) > 0 {
		return res, v, nil
	}
	source := v.Manifest.Source
	if source == "" {
		source = a.Refresher.Source().Name()
	}
	m := ledger.Manifest{Receipts: res.Receipts, Source: source, Parent: v.Manifest.Batch, Failed: res.Failed, Partial: slices.Clone(res.Partial), Refreshed: &ledger.Refreshed{Dims: req.Dims}}
	out, err := pub.publish(ctx, v.latestAtOpen, m, v)
	res.Batch = out.Manifest.Batch
	res.Import = out.ImportResult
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

func (pub *collectionBatch) refreshGroups(ctx context.Context, v *View, req RefreshRequest, stale []*swtele.Device, res *RefreshResult) error {
	a := pub.app
	width := batch.DefaultWorkers
	if sized, ok := a.Refresher.(interface{ RefreshWidth() int }); ok && sized.RefreshWidth() > 0 {
		width = sized.RefreshWidth()
	}
	var unavailable error
	sources, err := a.parentSources(v.Manifest.Source, a.Refresher.Source())
	if err != nil {
		return err
	}
	if err := a.stageReused(ctx, v, req, res, sources); err != nil {
		return err
	}
	for group := range slices.Chunk(stale, width) {
		hosts, bases, missing, err := a.refreshInputs(ctx, v, group, req.Inventory, sources)
		res.Failed = append(res.Failed, missing...)
		if err != nil {
			return err
		}
		if len(hosts) == 0 {
			unavailable = errors.Join(unavailable, ErrNoSource)
			continue
		}
		groups, reused := a.dimensionGroups(v, req, hosts, bases)
		for _, part := range groups {
			cr, collectErr := part.acquire(ctx, a, req.Events, bases, reused)
			if err := ctx.Err(); err != nil {
				return err
			}
			reported := len(cr.Failed)
			if err := cr.checkRefresh(part.hosts); err != nil {
				return err
			}
			cr.attachReused(bases, reused)
			res.Failed = append(res.Failed, cr.Failed...)
			res.Partial = append(res.Partial, cr.Partial...)
			res.Receipts = append(res.Receipts, cr.Receipts...)
			if collectErr != nil {
				if reported != len(part.hosts) || len(cr.Captures) > 0 {
					return fmt.Errorf("workflow: %w", collectErr)
				}
				// An entire group can consist of unsupported or unavailable
				// members. Its failures must not suppress later groups.
				unavailable = errors.Join(unavailable, collectErr)
				continue
			}
			if err := pub.stageRound(ctx, v, req, bases, cr.Captures, res); err != nil {
				return err
			}
		}
	}
	if len(pub.results) == 0 && unavailable != nil {
		return errors.Join(ErrNoCaptures, unavailable)
	}
	return ctx.Err()
}

func (pub *collectionBatch) stageRound(ctx context.Context, v *View, req RefreshRequest, bases map[netip.Addr]capture.Capture, captures []capture.Capture, res *RefreshResult) error {
	results, inputs := pub.app.decodeRound(ctx, v, req, bases, captures, res)
	if err := ctx.Err(); err != nil {
		return err
	}
	pub.results = append(pub.results, results...)
	for _, raw := range inputs {
		if pub.stage == nil {
			pub.inputs = append(pub.inputs, raw)
		} else if err := pub.stage.Put(ctx, raw); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) staleDevices(v *View, req RefreshRequest, res *RefreshResult) []*swtele.Device {
	var stale []*swtele.Device
	if req.pending == nil {
		req.pending = a.pendingDimensions(v, req)
	}
	for _, d := range req.Devices {
		dims := a.QueryDimensions(d, req.Dims)
		if _, staleHost := req.pending[d.Identity.Mgmt]; !staleHost {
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
		if ctx.Err() != nil {
			break
		}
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
			if rc != nil && (ledger.IdentityConflict(*rc) || ledger.CaptureConflict(fresh)) {
				rc.Failure = failure.CodeDrifted
			} else if rc != nil && rc.Failure == "" {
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

func (a *App) refreshInputs(ctx context.Context, v *View, stale []*swtele.Device, allowNew bool, sources []Source) ([]netip.Addr, map[netip.Addr]capture.Capture, []string, error) {
	var failed []string
	var hosts []netip.Addr
	bases := map[netip.Addr]capture.Capture{}
	for _, d := range stale {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		h := d.Identity.Mgmt
		if parent := v.Ledger.ByMgmt(h); parent == nil || a.superseded(parent) || !parent.SameObservation(d.Identity) {
			bases[h] = capture.Capture{}
			hosts = append(hosts, h)
		} else if c, ok, err := a.parentInput(ctx, d, v.Manifest.Inputs[h.String()], sources); err != nil {
			return nil, nil, nil, err
		} else if ok {
			bases[h] = c
			hosts = append(hosts, h)
		} else if allowNew {
			bases[h] = capture.Capture{}
			hosts = append(hosts, h)
		} else {
			failed = append(failed, h.String())
		}
	}
	return hosts, bases, failed, ctx.Err()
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
	out.restrictedTopology = v.restrictedTopology || l.Len() < v.Ledger.Len() || l.Len() < len(inventory)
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
	return &View{restrictedTopology: true, Manifest: ledger.Manifest{ObservationSkew: v.Manifest.ObservationSkew, TrunkLimit: v.Manifest.TrunkLimit}, Ledger: l, Graph: topology.Build(l), Prev: v.Ledger, previous: v, withPrev: v.withPrev, latestAtOpen: v.latestAtOpen}
}
