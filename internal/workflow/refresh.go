package workflow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/capture"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// Refresher returns only the requested commands from the current invocation.
type Refresher interface {
	Refresh(ctx context.Context, hosts []netip.Addr, dims []evidence.Dimension) (CollectResult, error)
	Dimensions(platform string) []evidence.Dimension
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
}

// RefreshResult reports a refresh.
type RefreshResult struct {
	// Batch is the new batch, "" when every device was fresh enough.
	Batch     string   `json:"batch,omitempty"`
	Refreshed []string `json:"refreshed,omitempty"`
	Fresh     []string `json:"fresh,omitempty"`
	Failed    []string `json:"failed,omitempty"`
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
	}
	return true
}

// Live builds a query view exclusively from this invocation. Historical batches
// and configuration overlays cannot supply missing runtime observations.
func (a *App) Live(ctx context.Context, devices []*swtele.Device, dims []evidence.Dimension) (*View, error) {
	if a.Refresher == nil {
		return nil, ErrNoRefresher
	}
	hosts := make([]netip.Addr, 0, len(devices))
	pending := make(map[netip.Addr]*swtele.Device, len(devices))
	for _, d := range devices {
		h := d.Identity.Mgmt
		hosts = append(hosts, h)
		pending[h] = d
	}
	cr, err := a.Refresher.Refresh(ctx, hosts, dims)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil && len(cr.Captures) == 0 {
		return nil, err
	}
	var failures []error
	if err != nil {
		failures = append(failures, err)
	}
	current := make([]*swtele.Device, 0, len(hosts))
	for _, c := range cr.Captures {
		target := pending[c.Host]
		if target == nil {
			return nil, fmt.Errorf("workflow: unexpected live capture for %s", c.Host)
		}
		r := a.decodeCapture(ctx, onlineInput(capture.Capture{}, c), nil, &swtele.Device{Identity: target.Identity})
		if r.err != nil {
			failures = append(failures, fmt.Errorf("workflow: live capture %s: %w", c.Host, r.err))
			delete(pending, c.Host)
			continue
		}
		required := a.Refresher.Dimensions(target.Identity.Platform)
		var applicable []evidence.Dimension
		for _, dim := range required {
			if dim != swtele.DimConfig && (len(dims) == 0 || slices.Contains(dims, dim)) {
				applicable = append(applicable, dim)
			}
		}
		if len(applicable) == 0 || !r.dev.Coverage.Complete(applicable...) {
			failures = append(failures, fmt.Errorf("workflow: incomplete live coverage for %s", c.Host))
			delete(pending, c.Host)
			continue
		}
		delete(pending, c.Host)
		current = append(current, r.dev)
	}
	missing := slices.Clone(cr.Failed)
	for host := range pending {
		missing = append(missing, host.String())
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		failures = append(failures, fmt.Errorf("workflow: missing live captures for %v", slices.Compact(missing)))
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
	var stale []*swtele.Device
	now := a.now()
	for _, d := range req.Devices {
		dims := req.Dims
		if len(dims) == 0 && a.Refresher != nil {
			dims = a.Refresher.Dimensions(d.Identity.Platform)
		}
		if freshEnough(d, dims, req.MaxAge, now) {
			res.Fresh = append(res.Fresh, d.Name())
		} else {
			stale = append(stale, d)
		}
	}
	if len(stale) == 0 {
		return res, v, nil
	}
	if a.Refresher == nil {
		return res, v, ErrNoRefresher
	}
	hosts, bases, missing := a.refreshInputs(ctx, v, stale)
	res.Failed = missing
	if err := ctx.Err(); err != nil {
		return res, v, fmt.Errorf("workflow: %w", err)
	}
	if len(hosts) == 0 {
		return res, v, fmt.Errorf("%w: %w", ErrNoCaptures, ErrNoSource)
	}
	cr, err := a.Refresher.Refresh(ctx, hosts, req.Dims)
	res.Failed = append(res.Failed, cr.Failed...)
	if err != nil {
		return res, v, fmt.Errorf("workflow: %w", err)
	}
	results := make([]decoded, 0, len(cr.Captures))
	inputs := make([]capture.Capture, 0, len(cr.Captures))
	for _, fresh := range cr.Captures {
		h := fresh.Host
		base, selected := bases[h]
		if !selected {
			continue
		}
		parent := v.Ledger.Device(h.String())
		full, c := a.decodeRefresh(ctx, parent, base, fresh, req)
		if full.err != nil {
			res.Failed = append(res.Failed, h.String())
			continue
		}
		results = append(results, full)
		inputs = append(inputs, c)
		res.Refreshed = append(res.Refreshed, full.dev.Name())
	}
	slices.Sort(res.Failed)
	m := ledger.Manifest{Source: v.Manifest.Source, Parent: v.Manifest.Batch, Failed: res.Failed, Refreshed: &ledger.Refreshed{Dims: req.Dims}}
	out, err := a.publish(ctx, v.latestAtOpen, m, results, inputs, v.Ledger)
	res.Batch = out.Manifest.Batch
	if err != nil {
		return res, v, err
	}
	if v.withPrev {
		out.view.Prev, out.view.withPrev = v.Ledger, true
	}
	return res, out.view, nil
}

func (a *App) refreshInputs(ctx context.Context, v *View, stale []*swtele.Device) ([]netip.Addr, map[netip.Addr]capture.Capture, []string) {
	var failed []string
	sources := a.parentSources(v.Manifest.Source, a.Refresher.Source())
	var hosts []netip.Addr
	bases := map[netip.Addr]capture.Capture{}
	for _, d := range stale {
		h := d.Identity.Mgmt
		if c, ok := a.parentInput(ctx, d, v.Manifest.Inputs[h.String()], sources); ok {
			bases[h] = c
			hosts = append(hosts, h)
		} else {
			failed = append(failed, h.String())
		}
	}
	return hosts, bases, failed
}

// decodeRefresh proves that this invocation supplied one of the requested
// dimensions before decoding it alongside the preserved parent outputs.
func (a *App) decodeRefresh(ctx context.Context, parent *swtele.Device, base, fresh capture.Capture, req RefreshRequest) (decoded, capture.Capture) {
	r := a.decodeCapture(ctx, onlineInput(capture.Capture{}, fresh), nil, parent)
	if r.err != nil {
		return r, capture.Capture{}
	}
	if !observed(r.dev, req.Dims) {
		return decoded{host: fresh.Host, err: ErrNoCaptures}, capture.Capture{}
	}
	c := onlineInput(base, fresh)
	full := a.decodeCapture(ctx, c, req.Configs, parent)
	// A different command on the same device cannot renew its attachments.
	if r.macAt.IsZero() || !full.macAt.After(parent.CollectedAt(swtele.DimMAC)) {
		full.macAt = time.Time{}
	}
	return full, c
}
