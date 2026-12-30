package workflow

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// PendingDimensions previews an explicit collection. Partial reuse needs
// the same immutable parent input as execution. Verify one device at a time
// and never retain its raw evidence in the public plan.
func (a *App) PendingDimensions(ctx context.Context, v *View, targets []*swtele.Device, dims []evidence.Dimension, age time.Duration, raw Source) (map[netip.Addr][]evidence.Dimension, error) {
	pending := a.pendingDimensions(v, RefreshRequest{Devices: targets, Dims: dims, MaxAge: age, ExplicitDimensions: true})
	var sources []Source
	for _, d := range targets {
		host := d.Identity.Mgmt
		if n := len(pending[host]); n == 0 || n == len(dims) {
			continue
		}
		if sources == nil {
			var err error
			sources, err = a.parentSources(v.Manifest.Source, raw)
			if err != nil {
				return nil, err
			}
		}
		_, bases, _, err := a.refreshInputs(ctx, v, []*swtele.Device{d}, true, sources)
		if err != nil {
			return nil, err
		}
		if bases[host].Empty() {
			pending[host] = dims
		}
	}
	return pending, ctx.Err()
}

func (a *App) pendingDimensions(v *View, req RefreshRequest) map[netip.Addr][]evidence.Dimension {
	targets, dims, age := req.Devices, req.Dims, req.MaxAge
	now := a.now()
	rcs := receiptIndex(v.Manifest.Receipts)
	failed := map[string]bool{}
	for _, host := range v.Manifest.Failed {
		failed[host] = true
	}
	out := make(map[netip.Addr][]evidence.Dimension, len(targets))
	for _, d := range targets {
		host := d.Identity.Mgmt
		supported := a.QueryDimensions(d, dims)
		if len(supported) == 0 || age <= 0 || a.superseded(d) || failed[host.String()] {
			out[host] = dims
			continue
		}
		// A file-only import can attest its model using the input digest
		// without per-command receipts. Never use this compatibility path
		// for explicit collection, including dry-run.
		legacy := !req.StrictReuse && !req.ExplicitDimensions && v.Manifest.CollectionID == "" && v.Manifest.Inputs[host.String()].Valid()
		var pending []evidence.Dimension
		for _, dim := range supported {
			one := []evidence.Dimension{dim}
			window := age
			if ttl := a.DimensionTTL[dim]; ttl > 0 {
				window = min(window, ttl)
			}
			if !freshEnough(d, one, window, now, legacy) || !reusableReceipt(rcs[host], d, one) {
				pending = append(pending, dim)
			}
		}
		if len(pending) == 0 {
			continue
		}
		if a.Refresher == nil || len(pending) == len(supported) {
			out[host] = dims
			continue
		}
		out[host] = a.expandSharedProbes(d, supported, pending)
	}
	return out
}

func (a *App) expandSharedProbes(d *swtele.Device, supported, pending []evidence.Dimension) []evidence.Dimension {
	// If two dimensions share a probe we cannot join old and new
	// versions of that command in one evidence set.
	commands := map[string]bool{}
	for i := 0; i < len(pending); i++ {
		for _, cmd := range a.Refresher.Commands(d.Identity, pending[i]) {
			commands[cmd] = true
		}
		for _, dim := range supported {
			if slices.Contains(pending, dim) {
				continue
			}
			obs := d.Acquisition[dim]
			if len(obs.Commands) == 0 || slices.ContainsFunc(obs.Commands, func(c cache.CommandReceipt) bool { return commands[c.Command] }) {
				pending = append(pending, dim)
			}
		}
	}
	return pending
}

type dimensionGroup struct {
	hosts []netip.Addr
	dims  []evidence.Dimension
}

// A parent is admissible only after the immutable batch digest has been
// verified. Missing raw data widens the probes to the original request only.
func (a *App) dimensionGroups(v *View, req RefreshRequest, hosts []netip.Addr, bases map[netip.Addr]capture.Capture) ([]dimensionGroup, map[netip.Addr]cache.Receipt) {
	var groups []dimensionGroup
	reused := map[netip.Addr]cache.Receipt{}
	for _, host := range hosts {
		dims := req.Dims
		d := v.Ledger.ByMgmt(host)
		if pending := req.pending[host]; d != nil && len(pending) > 0 && !bases[host].Empty() {
			dims = pending
			cached := slices.DeleteFunc(a.QueryDimensions(d, req.Dims), func(dim evidence.Dimension) bool { return slices.Contains(dims, dim) })
			if len(cached) > 0 {
				reused[host] = StoredReceipt(d, cache.SourceReused, cached)
			}
		}
		i := slices.IndexFunc(groups, func(g dimensionGroup) bool { return slices.Equal(g.dims, dims) })
		if i < 0 {
			i = len(groups)
			groups = append(groups, dimensionGroup{dims: dims})
		}
		groups[i].hosts = append(groups[i].hosts, host)
	}
	return groups, reused
}

// Keep the spooled observations and decoder inputs tied to identical command proofs.
func (part dimensionGroup) acquire(ctx context.Context, a *App, requested CollectionEvents, bases map[netip.Addr]capture.Capture, reused map[netip.Addr]cache.Receipt) (CollectResult, error) {
	hosts := part.hosts
	events := requested
	if requested.Observe != nil && len(reused) > 0 {
		events.Observe = func(c capture.Capture) error {
			if rc, ok := reused[c.Host]; ok {
				c = onlineInput(retainedInputs(bases[c.Host], rc), c)
			}
			return requested.Observe(c)
		}
	}
	return a.Refresher.Refresh(ctx, hosts, part.dims, events)
}

// Attach only after checkRefresh has rejected any stale proof returned by
// the driver. The parent is the sole authority for reusable observations.
func (cr *CollectResult) attachReused(bases map[netip.Addr]capture.Capture, reused map[netip.Addr]cache.Receipt) {
	if len(reused) == 0 {
		return
	}
	index := receiptIndex(cr.Receipts)
	for i, c := range cr.Captures {
		if proof, ok := reused[c.Host]; ok && index[c.Host] != nil {
			rc := index[c.Host]
			rc.Dimensions = append(rc.Dimensions, proof.Dimensions...)
			rc.Identity = cache.ObservationIdentity(rc.Dimensions)
			cr.Captures[i] = onlineInput(retainedInputs(bases[c.Host], proof), c)
		}
	}
}

func retainedInputs(base capture.Capture, proof cache.Receipt) capture.Capture {
	keep := map[string]bool{}
	for _, dim := range proof.Dimensions {
		for _, cmd := range dim.Commands {
			keep[cmd.Command] = true
		}
	}
	base.Outputs = slices.DeleteFunc(slices.Clone(base.Outputs), func(o capture.Output) bool { return !keep[o.Command] })
	return base
}

// Reused members join a new collection with their original command witnesses.
func (a *App) stageReused(ctx context.Context, v *View, req RefreshRequest, res *RefreshResult, sources []Source) error {
	if req.Events.Observe == nil {
		return nil
	}
	for i, d := range res.Current {
		base, ok, err := a.parentInput(ctx, d, v.Manifest.Inputs[d.Identity.Mgmt.String()], sources)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNoSource
		}
		if err := req.Events.Observe(retainedInputs(base, res.Receipts[i])); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) markUnsupported(req RefreshRequest, res *RefreshResult) {
	if !req.ExplicitDimensions {
		return
	}
	index := receiptIndex(res.Receipts)
	for _, d := range res.Current {
		rc := index[d.Identity.Mgmt]
		supported := a.QueryDimensions(d, req.Dims)
		if rc == nil || len(supported) == len(req.Dims) {
			continue
		}
		res.Partial = append(res.Partial, d.Identity.Mgmt.String())
		for _, dim := range req.Dims {
			if slices.Contains(supported, dim) || slices.ContainsFunc(rc.Dimensions, func(dr cache.DimensionReceipt) bool { return dr.Dimension == dim }) {
				continue
			}
			rc.Dimensions = append(rc.Dimensions, cache.SummarizeCommands(dim, nil))
		}
		rc.Identity = cache.ObservationIdentity(rc.Dimensions)
	}
}
