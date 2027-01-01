package workflow

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/swtele"
)

func advanceMaintenance(nodes ...*swtele.Device) {
	for _, d := range nodes {
		d.Observed = d.Observed.Add(10 * time.Minute)
		for k := range d.Collected {
			d.Collected[k] = d.Observed
		}
	}
}

func compareMaintenance(t *testing.T, prev, now *View, edge *swtele.Device, port string, opts MaintenanceOptions) *MaintenanceReport {
	t.Helper()
	prev.Ledger.Batch, prev.Manifest.Batch = "earlier", "earlier"
	opts.Previous, opts.PreviousNetwork = prev, opts.Network
	return simulate(t, now, edge, port, opts)
}

func TestMaintenanceReviewAlternateExit(t *testing.T) {
	t.Parallel()
	build := func(current bool) (*View, *swtele.Device, *swtele.Device, MaintenanceOptions) {
		edge, core, dist := networkNode(1, "access"), networkNode(2, "core"), networkNode(3, "distribution")
		networkCable(edge, "GE1/0/1", core, "GE1/0/1")
		networkCable(edge, "GE1/0/2", dist, "GE1/0/2")
		networkCable(dist, "GE1/0/3", core, "GE1/0/3")
		if current {
			advanceMaintenance(edge, core, dist)
		}
		v, o := maintenanceFixture(edge, core, dist)
		return v, edge, dist, o
	}
	prev, _, _, _ := build(false)
	now, edge, dist, o := build(true)
	dist.Interfaces.Get("GE1/0/3").Protocol = swtele.StateDown
	m := compareMaintenance(t, prev, now, edge, "GE1/0/1", o)
	p := m.Paths[0]
	if m.Comparison != "observed_changed" || p.Previous != "reachable" || p.Before != "reachable" ||
		!slices.Equal(p.BeforePath, p.PreviousPath) || p.PreviousExits.Peers != 2 || p.ExitsBefore.Peers != 1 ||
		!slices.Contains(m.ObservedChanges, "exits_reduced") || !slices.Contains(p.ObservedChanges, "exits_reduced") {
		t.Fatalf("unchanged primary path concealed lost backup: %+v", m)
	}
	dist.Collect(swtele.DimNeighbors, prev.Ledger.At)
	if m = compareMaintenance(t, prev, now, edge, "GE1/0/1", o); m.Comparison != "unverified" || len(m.ObservedChanges) > 0 {
		t.Fatal("non-advancing previous backup clock used in comparison", m)
	}
}

func TestMaintenanceReviewDifferentWitness(t *testing.T) {
	t.Parallel()
	build := func(current bool) (*View, *swtele.Device, MaintenanceOptions) {
		edge, core, dist := networkNode(1, "access"), networkNode(2, "core"), networkNode(3, "distribution")
		networkCable(edge, "GE1/0/1", core, "GE1/0/1")
		networkCable(edge, "GE1/0/2", dist, "GE1/0/2")
		networkCable(dist, "GE1/0/3", core, "GE1/0/3")
		if current {
			advanceMaintenance(edge, core, dist)
		}
		v, o := maintenanceFixture(edge, core, dist)
		if current {
			edge.Interfaces.Get("GE1/0/1").Protocol = swtele.StateDown
		}
		return v, edge, o
	}
	prev, _, _ := build(false)
	now, edge, o := build(true)
	m := compareMaintenance(t, prev, now, edge, "GE1/0/2", o)
	p := m.Paths[0]
	if m.Comparison != "observed_changed" || len(p.PreviousPath) != 1 || len(p.BeforePath) != 2 || p.ObservedSharedTransit == "" ||
		!slices.Contains(m.ObservedChanges, "path_changed") || !slices.Contains(m.ObservedChanges, "redundancy_reduced") {
		t.Fatalf("actual path and shared transit change missed: %+v", m)
	}
}

func TestMaintenanceReviewBundle(t *testing.T) {
	t.Parallel()
	a, b := pairedSwitches()
	prev, _ := maintenanceFixture(a, b)
	edge, core := pairedSwitches()
	advanceMaintenance(edge, core)
	now, o := maintenanceFixture(edge, core)
	read := func() *MaintenanceReport { return compareMaintenance(t, prev, now, edge, "Po1", o) }
	if m := read(); m.Comparison != "observed_unchanged" || m.Lost != 1 || len(m.ObservedChanges) != 0 {
		t.Fatalf("simulated withdrawal contaminated review: %+v", m)
	}
	for _, d := range []*swtele.Device{edge, core} {
		d.Interfaces.Get(d.Aggregates[0].Members[0].Port).Speed = swtele.Some[uint64](5e9)
	}
	if m := read(); m.Comparison != "observed_changed" || !slices.Equal(m.ObservedChanges, []string{"capacity_reduced"}) ||
		*m.PreviousBundle.Capacity != 20e9 || *m.PreviousPeerBundle.Capacity != 20e9 || *m.Bundle.CapacityBefore != 15e9 {
		t.Fatalf("capacity transition not separated from simulation: %+v", m)
	}
	for _, d := range []*swtele.Device{edge, core} {
		d.Aggregates[0].Members[0].Selected = false
		d.Interfaces.Get(d.Aggregates[0].Members[0].Port).Oper = swtele.StateDown
	}
	if m := read(); m.Comparison != "observed_changed" || !slices.Contains(m.ObservedChanges, "members_changed") ||
		!slices.Contains(m.ObservedChanges, "redundancy_reduced") || *m.PreviousBundle.Active != 2 || *m.Bundle.ActiveBefore != 1 {
		t.Fatalf("bundle shrink not reported: %+v", m)
	}
	core.Identity.ID = "replacement"
	if m := read(); m.Comparison != "unverified" || len(m.ObservedChanges) != 0 {
		t.Fatal("replaced peer compared to original", m)
	}
}

func TestMaintenanceReviewDoesNotConfuseOutageWithRedundancy(t *testing.T) {
	t.Parallel()
	for _, restore := range []bool{false, true} {
		before := MaintenancePath{Before: "reachable", ObservedSharedTransit: "dist"}
		after := MaintenancePath{Before: "blocked"}
		if restore {
			before, after = after, before
		}
		after.compare(&before)
		if !slices.Equal(after.ObservedChanges, []string{"reachability_changed"}) {
			t.Fatalf("shared transit cannot be compared across an outage: %v", after.ObservedChanges)
		}
	}
}

func TestMaintenanceReviewEffectiveCapacity(t *testing.T) {
	t.Parallel()
	a, b := asymmetricSwitches()
	b.Interfaces.Get("GE2/0/4").Speed = swtele.Some[uint64](10e9)
	b.Interfaces.Get("GE2/0/3").Speed = swtele.Some[uint64](1e9)
	prev, _ := maintenanceFixture(a, b)
	edge, core := asymmetricSwitches()
	advanceMaintenance(edge, core)
	now, o := maintenanceFixture(edge, core)
	m := compareMaintenance(t, prev, now, edge, "Po1", o)
	if m.Comparison != "observed_changed" || !slices.Equal(m.ObservedChanges, []string{"capacity_reduced"}) {
		t.Fatalf("unchanged totals concealed a lower observed two-ended capacity: %+v", m)
	}
}
