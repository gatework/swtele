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

// Only compare independent observations. A hypothetical withdrawal (including
// its traffic estimates and gaps) is not a historical forwarding measurement.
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
	o.Network, o.Now = o.PreviousNetwork, prev.Ledger.At
	old, err := prev.Maintenance(ctx, d, port, o)
	if err != nil {
		return err
	}
	prior := old.Maintenance
	if prev.Ledger.Batch == w.v.Ledger.Batch || !m.ObservedAt.After(prior.ObservedAt) || !w.v.Ledger.At.After(prev.Ledger.At) {
		w.gap("time_not_advanced")
		return nil
	}
	if m.Object != prior.Object || swtele.InterfaceKey(m.Group) != swtele.InterfaceKey(prior.Group) ||
		m.PeerDeviceKey != prior.PeerDeviceKey || swtele.InterfaceKey(m.PeerGroup) != swtele.InterfaceKey(prior.PeerGroup) {
		w.gap("object_changed")
		return nil
	}
	rows := make(map[maintenanceKey]*MaintenancePath, len(prior.Paths))
	for i := range prior.Paths {
		p := &prior.Paths[i]
		rows[p.key()] = p
	}
	if !m.comparable(rows, prior) || !w.advanced(prev, prior) {
		w.gap("comparison_incomplete")
		return nil
	}
	m.PreviousBundle = m.compareBundle(prior.Bundle, m.Bundle)
	m.PreviousPeerBundle = m.compareBundle(prior.PeerBundle, m.PeerBundle)
	m.compareCapacity(prior.EffectiveCapacityBefore, m.EffectiveCapacityBefore)
	if swtele.InterfaceKey(m.PeerPort) != swtele.InterfaceKey(prior.PeerPort) {
		addCode(&m.ObservedChanges, "path_changed")
	}
	for i := range m.Paths {
		p := &m.Paths[i]
		p.compare(rows[p.key()])
		for _, code := range p.ObservedChanges {
			addCode(&m.ObservedChanges, code)
		}
	}
	m.Comparison = "observed_unchanged"
	if len(m.ObservedChanges) > 0 {
		m.Comparison = "observed_changed"
	}
	return nil
}

func (m *MaintenanceReport) comparable(rows map[maintenanceKey]*MaintenancePath, prior *MaintenanceReport) bool {
	if len(rows) == 0 || len(m.Paths) != len(rows) || len(prior.Paths) != len(rows) {
		return false
	}
	for _, report := range []*MaintenanceReport{m, prior} {
		if report.Group != "" && (report.lacpGap() != "" || !observedBundle(report.Bundle) || !observedBundle(report.PeerBundle)) {
			return false
		}
		for _, code := range report.Gaps {
			switch code {
			case "traversal_limit", "direction_unknown", "vlan_unknown", "vlan_mismatch", "attachment_unverified", "scope_unverified", "peer_bundle_conflict", "peer_bundle_unverified":
				return false
			}
		}
	}
	for i := range m.Paths {
		p := &m.Paths[i]
		old := rows[p.key()]
		if old == nil || old.Before == "unknown" || p.Before == "unknown" || p.observationGap || old.observationGap {
			return false
		}
	}
	return true
}

func observedBundle(b *BundleAssessment) bool {
	return b != nil && b.ActiveBefore != nil && b.CapacityBefore != nil && len(b.ActivePorts) == *b.ActiveBefore &&
		!slices.Contains(b.ActivePorts, "")
}

// Validate both the former and current witnesses. A lost secondary path
// must not silently disappear because its switch was omitted from a refresh.
func (w *withdrawal) advanced(prev *View, prior *MaintenanceReport) bool {
	required := map[string]bool{swtele.ObservationKey(w.root.Identity): false}
	if prior.PeerDeviceKey != "" {
		required[prior.PeerDeviceKey] = false
	}
	for _, r := range []*MaintenanceReport{w.report, prior} {
		for i := range r.Paths {
			if !r.Paths[i].requireObservedDevices(required) {
				return false
			}
		}
	}
	before := prev.Measurements()
	for _, d := range w.v.Ledger.Devices() {
		key := swtele.ObservationKey(d.Identity)
		gateway, needed := required[key]
		if !needed {
			continue
		}
		if !w.advancedDevice(d, before, gateway) {
			return false
		}
		delete(required, key)
	}
	return len(required) == 0
}

func (p *MaintenancePath) requireObservedDevices(required map[string]bool) bool {
	include := func(key string) {
		if _, ok := required[key]; !ok {
			required[key] = false
		}
	}
	include(p.Origin)
	required[p.Destination] = true
	for _, hops := range [][]MaintenanceHop{p.BeforePath, p.observedRoutes} {
		for _, h := range hops {
			if h.Port == "" || h.PeerPort == "" {
				return false
			}
			include(h.From)
			include(h.To)
		}
	}
	return true
}

func (w *withdrawal) advancedDevice(d *swtele.Device, before *MeasurementIndex, gateway bool) bool {
	old := before.view.Ledger.ByMgmt(d.Identity.Mgmt)
	if old == nil || !old.SameObservation(d.Identity) || old.Identity.Site != d.Identity.Site || w.obs.index.hardwareChanged(d, before, old) {
		return false
	}
	dims := []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimSTP}
	if gateway {
		dims = append(dims, swtele.DimAddresses)
	}
	if len(d.Aggregates) > 0 || len(old.Aggregates) > 0 {
		dims = append(dims, swtele.DimAggregates)
	}
	for _, dim := range dims {
		a, b := before.Ref(old, "", dim), w.ref(d, dim)
		age := before.view.Ledger.At.Sub(a.ObservedAt)
		if !usableForWithdrawal(a) || b.Gap != "" || !b.ObservedAt.After(a.ObservedAt) || age < 0 || age > w.opts.TTL {
			return false
		}
	}
	return true
}

func samePublicPort(a, b string) bool { return swtele.InterfaceKey(a) == swtele.InterfaceKey(b) }

func sameMaintenanceHop(a, b MaintenanceHop) bool {
	return a.From == b.From && a.To == b.To && samePublicPort(a.Port, b.Port) && samePublicPort(a.PeerPort, b.PeerPort)
}

func (p *MaintenancePath) compare(old *MaintenancePath) {
	p.Previous, p.PreviousPath, p.PreviousExits = old.Before, old.BeforePath, old.ExitsBefore
	p.PreviousSharedTransit = old.ObservedSharedTransit
	if p.Previous != p.Before {
		addCode(&p.ObservedChanges, "reachability_changed")
	}
	if !slices.EqualFunc(old.BeforePath, p.BeforePath, sameMaintenanceHop) || !slices.EqualFunc(old.observedRoutes, p.observedRoutes, sameMaintenanceHop) {
		addCode(&p.ObservedChanges, "path_changed")
	}
	a, b := old.ExitsBefore, p.ExitsBefore
	if a != nil && b != nil {
		if a.Links > b.Links || a.Logical > b.Logical || a.Peers > b.Peers {
			addCode(&p.ObservedChanges, "exits_reduced")
		}
		if a.Links < b.Links || a.Logical < b.Logical || a.Peers < b.Peers {
			addCode(&p.ObservedChanges, "exits_increased")
		}
	}
	// A blocked route cannot provide a second witness of path independence.
	if old.Before == "reachable" && p.Before == "reachable" && old.ObservedSharedTransit != p.ObservedSharedTransit {
		switch {
		case p.ObservedSharedTransit == "":
			addCode(&p.ObservedChanges, "redundancy_increased")
		case old.ObservedSharedTransit == "":
			addCode(&p.ObservedChanges, "redundancy_reduced")
		default:
			addCode(&p.ObservedChanges, "path_changed")
		}
	}
	if old.EdgePorts != p.EdgePorts {
		addCode(&p.ObservedChanges, "edge_ports_changed")
	}
}

func (m *MaintenanceReport) compareBundle(old, now *BundleAssessment) *ObservedBundle {
	if old == nil || now == nil {
		return nil
	}
	if !slices.EqualFunc(old.ActivePorts, now.ActivePorts, samePublicPort) {
		addCode(&m.ObservedChanges, "members_changed")
	}
	switch {
	case *old.ActiveBefore > *now.ActiveBefore:
		addCode(&m.ObservedChanges, "redundancy_reduced")
	case *old.ActiveBefore < *now.ActiveBefore:
		addCode(&m.ObservedChanges, "redundancy_increased")
	}
	m.compareCapacity(old.CapacityBefore, now.CapacityBefore)
	if old.MinLinks != nil && now.MinLinks != nil && *old.MinLinks != *now.MinLinks {
		addCode(&m.ObservedChanges, "min_links_changed")
	}
	return &ObservedBundle{Active: old.ActiveBefore, Capacity: old.CapacityBefore, Members: old.ActivePorts, MinLinks: old.MinLinks}
}

func (m *MaintenanceReport) compareCapacity(old, now *uint64) {
	if old == nil || now == nil {
		return
	}
	switch {
	case *old > *now:
		addCode(&m.ObservedChanges, "capacity_reduced")
	case *old < *now:
		addCode(&m.ObservedChanges, "capacity_increased")
	}
}
