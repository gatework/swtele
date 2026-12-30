package workflow

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

type maintenanceKey struct {
	origin, goal, destination string
	vlan                      int
}

func (p *MaintenancePath) key() maintenanceKey {
	return maintenanceKey{p.Origin, p.Goal, p.Destination, p.VLAN}
}

// Replay both publications independently. Only the observed column is
// compared. A simulated outcome is never presented as a new observation.
func (w *withdrawal) compare(ctx context.Context, port string) error {
	prev, m := w.opts.Previous, w.report
	m.Compare, m.Comparison = prev.Ledger.Batch, "unverified"
	d := prev.Ledger.ByMgmt(w.root.Identity.Mgmt)
	if d == nil || !d.SameObservation(w.root.Identity) || w.obs.index.hardwareChanged(w.root, prev.Measurements(), d) {
		w.gap("device_changed")
		return nil
	}
	o := w.opts
	o.Previous = nil
	o.Network = o.PreviousNetwork
	o.Now = prev.Ledger.At
	old, err := prev.Maintenance(ctx, d, port, o)
	if err != nil {
		return err
	}
	prior := old.Maintenance
	if !m.ObservedAt.After(prior.ObservedAt) || !w.v.Ledger.At.After(prev.Ledger.At) {
		w.gap("time_not_advanced")
		return nil
	}
	if m.Object != prior.Object || swtele.InterfaceKey(m.Group) != swtele.InterfaceKey(prior.Group) {
		w.gap("object_changed")
		return nil
	}
	if len(prior.Gaps) > 0 || len(m.Gaps) > 0 || len(m.Paths) == 0 || len(m.Paths) != len(prior.Paths) {
		w.gap("comparison_incomplete")
		return nil
	}
	index := map[maintenanceKey]string{}
	for _, p := range prior.Paths {
		index[p.key()] = p.Before
	}
	for _, p := range m.Paths {
		if index[p.key()] == "" || p.Before == "unknown" || !w.advanced(prev, p) {
			w.gap("comparison_incomplete")
			return nil
		}
	}
	m.Comparison = "observed_unchanged"
	for i := range m.Paths {
		p := &m.Paths[i]
		p.Previous = index[p.key()]
		if p.Previous != p.Before {
			m.Comparison = "observed_changed"
		}
	}
	return nil
}

func (w *withdrawal) advanced(prev *View, p MaintenancePath) bool {
	before := prev.Measurements()
	for _, d := range w.v.Ledger.Devices() {
		k := swtele.ObservationKey(d.Identity)
		if k != p.Origin && k != p.Destination && !slices.ContainsFunc(p.BeforePath, func(h MaintenanceHop) bool { return h.From == k || h.To == k }) {
			continue
		}
		old := prev.Ledger.ByMgmt(d.Identity.Mgmt)
		if old == nil || !old.SameObservation(d.Identity) || w.obs.index.hardwareChanged(d, before, old) {
			return false
		}
		dims := []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimSTP}
		if k == p.Destination {
			dims = append(dims, swtele.DimAddresses)
		}
		if len(d.Aggregates) > 0 {
			dims = append(dims, swtele.DimAggregates)
		}
		for _, dim := range dims {
			a, b := before.Ref(old, "", dim), w.ref(d, dim)
			if !usableForWithdrawal(a) || b.Gap != "" || !b.ObservedAt.After(a.ObservedAt) {
				return false
			}
		}
	}
	return true
}
