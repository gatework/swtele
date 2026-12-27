package workflow

import (
	"cmp"
	"context"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// RouteDisplay recovers vendor fields for the few historical routes printed to
// the terminal. The frozen query result and source observations stay immutable.
type RouteDisplay struct {
	app     *App
	view    *View
	source  Source
	decoded map[netip.Addr]*swtele.Device
}

// RouteDisplay starts a lazy, query-local cache. Missing evidence is memoized.
func (a *App) RouteDisplay(v *View) *RouteDisplay {
	return &RouteDisplay{app: a, view: v, decoded: make(map[netip.Addr]*swtele.Device)}
}

// NextHop returns the original forwarding decision enriched with independently
// verified display fields. Conflicting or unverified observations add nothing.
func (d *RouteDisplay) NextHop(ctx context.Context, host netip.Addr, vrf string, prefix netip.Prefix, protocol swtele.Protocol, hop swtele.NextHop) swtele.NextHop {
	if d == nil || d.view == nil || d.view.Ledger == nil || ctx.Err() != nil || !prefix.IsValid() {
		return hop
	}
	if r := hop.Reported; r.Protocol != "" && r.NextHop != "" && r.Interface != "" && hop.Preference.OK && hop.Metric.OK {
		return hop
	}
	original := d.view.Ledger.ByMgmt(host)
	if original == nil {
		return hop
	}
	family := swtele.RouteFamily(prefix.Addr())
	frozen := original.L3.Table(vrf, family)
	if frozen == nil || !frozen.Coverage.Complete() || frozen.ObservedAt.IsZero() {
		return hop
	}
	dev, loaded := d.decoded[host]
	if !loaded {
		dev = d.replay(ctx, original)
		d.decoded[host] = dev
	}
	if dev == nil {
		return hop
	}
	t := dev.L3.Table(vrf, family)
	if t == nil || !t.ObservedAt.Equal(frozen.ObservedAt) {
		return hop
	}
	selected, _, source := t.MatchPrefix(prefix)
	if source != frozen.Source() {
		return hop
	}
	var result swtele.NextHop
	found := false
	for _, e := range selected {
		if e.Prefix != prefix || e.Protocol != protocol {
			continue
		}
		for _, n := range e.NextHops {
			if !sameDisplayPath(n, hop, vrf) {
				continue
			}
			candidate := addDisplayFields(hop, n)
			if found && candidate != result {
				return hop
			}
			result, found = candidate, true
		}
	}
	if found {
		return result
	}
	return hop
}

func sameDisplayPath(n, old swtele.NextHop, vrf string) bool {
	return n.Action == old.Action && n.Address == old.Address && swtele.InterfaceKey(n.Interface) == swtele.InterfaceKey(old.Interface) &&
		cmp.Or(n.VRF, vrf, "default") == cmp.Or(old.VRF, vrf, "default") &&
		(!old.Preference.OK || !n.Preference.OK || old.Preference == n.Preference) &&
		(!old.Metric.OK || !n.Metric.OK || old.Metric == n.Metric) &&
		compatibleRouteField(old.CostTuple, n.CostTuple) &&
		compatibleRouteField(old.Reported.Protocol, n.Reported.Protocol) &&
		compatibleRouteField(old.Reported.NextHop, n.Reported.NextHop) &&
		compatibleRouteField(old.Reported.Interface, n.Reported.Interface) &&
		(!old.ReportedFrom.IsValid() || !n.ReportedFrom.IsValid() || old.ReportedFrom == n.ReportedFrom) &&
		(!old.AdvertisingRouter.IsValid() || !n.AdvertisingRouter.IsValid() || old.AdvertisingRouter == n.AdvertisingRouter)
}

func compatibleRouteField(old, seen string) bool {
	return old == "" || seen == "" || old == seen
}

func addDisplayFields(hop, n swtele.NextHop) swtele.NextHop {
	if !hop.Preference.OK {
		hop.Preference = n.Preference
	}
	if !hop.Metric.OK {
		hop.Metric = n.Metric
	}
	hop.CostTuple = cmp.Or(hop.CostTuple, n.CostTuple)
	hop.Reported.Protocol = cmp.Or(hop.Reported.Protocol, n.Reported.Protocol)
	hop.Reported.Interface = cmp.Or(hop.Reported.Interface, n.Reported.Interface)
	hop.Reported.NextHop = cmp.Or(hop.Reported.NextHop, n.Reported.NextHop)
	return hop
}

func (d *RouteDisplay) replay(ctx context.Context, original *swtele.Device) *swtele.Device {
	m := d.view.Manifest
	if m.Batch == "" || m.Source == "" || d.app == nil || d.app.OpenSource == nil || d.app.Decoder == nil {
		return nil
	}
	if d.source == nil {
		src, err := d.app.OpenSource(m.Source)
		if err != nil || src == nil {
			return nil
		}
		d.source = src
	}
	h := original.Identity.Mgmt
	rc := original.Acquisition[swtele.DimForwarding]
	var c capture.Capture
	if len(rc.Commands) > 0 {
		c = verifiedRouteCommands(ctx, d.source, h, rc.Commands)
	} else {
		var verified bool
		c, verified, _ = d.app.parentInput(ctx, original, m.Inputs[h.String()], []Source{d.source})
		if !verified {
			return nil
		}
	}
	if c.Empty() || c.Host != h || ledger.CaptureConflict(c) || ledger.DimensionConflict(rc) || ctx.Err() != nil {
		return nil
	}
	dev, err := d.app.Decoder.Decode(ctx, original.Identity, c)
	if err != nil {
		return nil
	}
	return dev
}

func verifiedRouteCommands(ctx context.Context, src Source, host netip.Addr, receipts []cache.CommandReceipt) capture.Capture {
	var names []string
	for _, r := range receipts {
		if r.Failure == "" && r.Source != cache.SourceUnavailable && r.Command != "" && r.Digest != "" && !r.ObservedAt.IsZero() {
			names = append(names, r.Command)
		}
	}
	if len(names) == 0 {
		return capture.Capture{}
	}
	var c capture.Capture
	var err error
	if s, ok := src.(interface {
		LoadCommands(ctx context.Context, host netip.Addr, commands []string) (capture.Capture, error)
	}); ok {
		c, err = s.LoadCommands(ctx, host, names)
	} else {
		c, err = src.Load(ctx, host)
	}
	if err != nil || c.Host != host {
		return capture.Capture{}
	}
	kept := make([]capture.Output, 0, len(names))
	for _, o := range c.Outputs {
		if o.OK() && slices.ContainsFunc(receipts, func(r cache.CommandReceipt) bool {
			return o.Command == r.Command && r.Source != cache.SourceUnavailable && r.Failure == "" && o.RecordedAt.Equal(r.ObservedAt) && r.Digest == o.Digest()
		}) {
			kept = append(kept, o)
		}
	}
	c.Outputs = kept
	return c
}
