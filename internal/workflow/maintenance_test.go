package workflow

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
)

func maintenanceFixture(edge, core *swtele.Device, other ...*swtele.Device) (*View, MaintenanceOptions) {
	nodes := append([]*swtele.Device{edge, core}, other...)
	for _, d := range nodes {
		for _, dim := range []evidence.Dimension{swtele.DimAddresses, swtele.DimSTP} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
		d.L2.STP.Enabled = swtele.Some(false)
		allowed := set.New(set.Range[int]{Min: 10, Max: 20})
		for _, p := range d.Interfaces.All() {
			p.Oper, p.Admin = swtele.StateUp, swtele.StateUp
			p.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: swtele.Some(1), Allowed: &allowed}
		}
	}
	user := edge.Interfaces.Ensure("GE1/0/24")
	user.Kind, user.Oper, user.Admin = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
	user.Switching = &swtele.Switchport{Mode: swtele.ModeAccess, PVID: swtele.Some(10)}
	gw := core.Interfaces.Ensure("Vlan10")
	gw.Kind, gw.Oper, gw.VLANID = swtele.KindSVI, swtele.StateUp, swtele.Some(10)
	gw.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix("198.51.100.1/24")}}
	snap := catalog.Snapshot{Scopes: []catalog.Scope{{ID: "lan"}}, Subnets: []catalog.Subnet{{Scope: "lan", CIDR: "198.51.100.0/24", Gateway: "198.51.100.1", VLAN: 10}}}
	return networkView(nodes...), MaintenanceOptions{Network: snap, Now: edge.Observed.Add(time.Minute), TTL: time.Hour}
}

func simulate(t *testing.T, v *View, d *swtele.Device, port string, o MaintenanceOptions) *MaintenanceReport {
	t.Helper()
	r, err := v.Maintenance(t.Context(), d, port, o)
	if err != nil || r.Maintenance == nil || r.Maintenance.ServiceVerified {
		t.Fatalf("invalid simulation %+v, %v", r, err)
	}
	return r.Maintenance
}

func TestMaintenanceSoleUplinkAndDevice(t *testing.T) {
	t.Parallel()
	edge, core := networkNode(1, "access"), networkNode(2, "core")
	networkCable(edge, "GE1/0/1", core, "GE1/0/1")
	v, o := maintenanceFixture(edge, core)
	before, _ := json.Marshal(v.Ledger.Devices())
	for _, tc := range []struct {
		root *swtele.Device
		port string
		lost int
	}{
		{edge, "GigabitEthernet1/0/1", 1}, {edge, "", 1}, {core, "", 2}, {core, "GE1/0/1", 1},
	} {
		m := simulate(t, v, tc.root, tc.port, o)
		if m.Lost != tc.lost || m.Verdict != "loss" || len(m.Gaps) > 0 {
			t.Fatalf("%s %s %+v", tc.root.Name(), tc.port, m)
		}
	}
	r := simulate(t, v, edge, "GE1/0/24", o)
	if !slices.Contains(r.Risks, "local_attachment_removed") || r.Paths[0].EdgePorts != 1 {
		t.Fatal(r)
	}
	after, _ := json.Marshal(v.Ledger.Devices())
	if string(before) != string(after) {
		t.Fatal("simulation mutated evidence")
	}
}

func TestMaintenanceAlternativeAndEvidence(t *testing.T) {
	t.Parallel()
	edge, core, dist := networkNode(1, "access"), networkNode(2, "core"), networkNode(3, "distribution")
	networkCable(edge, "GE1/0/1", core, "GE1/0/1")
	networkCable(edge, "GE1/0/2", dist, "GE1/0/2")
	networkCable(dist, "GE1/0/3", core, "GE1/0/3")
	v, o := maintenanceFixture(edge, core, dist)
	read := func() *MaintenanceReport { return simulate(t, v, edge, "GE1/0/1", o) }
	if m := read(); m.Degraded != 1 || m.Lost != 0 || len(m.Paths[0].AfterPath) != 2 || !slices.Contains(m.Risks, "shared_transit") {
		t.Fatal(m)
	}
	second := simulate(t, v, edge, "GE1/0/2", o)
	if second.Degraded != 1 || second.Paths[0].ExitsBefore == nil || second.Paths[0].ExitsBefore.Peers != 2 || second.Paths[0].ExitsAfter.Peers != 1 {
		t.Fatalf("lost secondary path not reported %+v", second)
	}
	i := dist.Interfaces.Get("GE1/0/3")
	i.Switching.PVID = swtele.Some(10)
	if r := read(); r.Lost != 1 {
		t.Fatal("native tag mismatch ignored", r)
	}
	i.Switching.PVID = swtele.Some(1)
	dist.Collect(swtele.DimSTP, dist.Observed.Add(-2*time.Minute))
	if r := read(); r.Lost != 0 || r.Unknown != 1 || !slices.Contains(r.Gaps, "observation_skew") {
		t.Fatal("skew used as loss", r)
	}
	dist.Collect(swtele.DimSTP, dist.Observed)
	dist.Observe(swtele.DimSTP, evidence.StatusPartial)
	if r := read(); r.Lost != 0 || r.Unknown != 1 {
		t.Fatal("partial STP used as conclusive", r)
	}
	o.Now = o.Now.Add(time.Hour)
	if r := read(); r.Verdict != "unknown" || !slices.Contains(r.Gaps, "stale_evidence") {
		t.Fatal("stale inputs", r)
	}
}

func TestMaintenanceBundlesAndDistinctMACs(t *testing.T) {
	t.Parallel()
	edge, core := loadedBundle(), networkNode(2, "core")
	for _, m := range edge.Aggregates[0].Members {
		networkCable(edge, m.Port, core, m.Port)
	}
	edge.Interfaces.Ensure("Po1").Kind = swtele.KindAggregate
	for n := range 37 {
		edge.L2.MACs = append(edge.L2.MACs, swtele.MACEntry{Kind: swtele.MACDynamic, VLAN: 10, MAC: swtele.MAC{2, 0, 0, 0, 0, byte(n + 1)}, Port: "Po1"})
	}
	v, o := maintenanceFixture(edge, core)
	m := simulate(t, v, edge, "GE1/0/1", o)
	if m.Verdict != "overload" || !slices.Contains(m.Risks, "out_overload") || slices.Contains(m.Risks, "in_overload") || m.Lost > 0 {
		t.Fatal(m)
	}
	edge.Aggregates[0].MinLinks = swtele.Some(2)
	if r := simulate(t, v, edge, "GE1/0/1", o); r.Lost != 1 || !slices.Contains(r.Risks, "min_links") {
		t.Fatal(r)
	}
	if r := simulate(t, v, edge, "Port-channel1", o); r.Lost != 1 || *r.Bundle.ActiveAfter != 0 {
		t.Fatal(r)
	}
	for port, want := range map[string]int{"GE1/0/1": 0, "Po1": 37} {
		a, b := v.Impact(edge.Identity.Mgmt.String(), port), v.Exposure(edge, port, 2)
		if a == nil || a.MACs == nil || *a.MACs != want || b.PotentialMACs == nil || *b.PotentialMACs != want {
			t.Fatalf("%s %+v %+v", port, a, b)
		}
	}
}

func TestMaintenanceFallbackAndUnverifiedAdjacency(t *testing.T) {
	t.Parallel()
	edge, a, b := networkNode(1, "access"), networkNode(2, "core"), networkNode(3, "core")
	networkCable(edge, "GE1/0/1", a, "GE1/0/1")
	networkCable(edge, "GE1/0/2", b, "GE1/0/2")
	v, o := maintenanceFixture(edge, a, b)
	b.Interfaces.Ensure("Vlan10").Kind = swtele.KindSVI
	*b.Interfaces.Get("Vlan10") = *a.Interfaces.Get("Vlan10")
	r := simulate(t, v, edge, "GE1/0/1", o)
	if r.Unknown != 2 || r.Lost != 0 || !slices.Contains(r.Gaps, "gateway_ambiguous") || !slices.Contains(r.Risks, "core_path_lost") {
		t.Fatal(r)
	}
	b.Interfaces.Get("Vlan10").VRF = "other"
	b.Neighbors = nil
	v = networkView(edge, a, b)
	if r = simulate(t, v, edge, "GE1/0/1", o); r.Unknown != 1 || r.Lost > 0 || !slices.Contains(r.Gaps, "neighbor_one_way") {
		t.Fatal(r)
	}
}

func TestMaintenanceReviewRejectsUnchangedTimeAndIdentity(t *testing.T) {
	t.Parallel()
	edge, core := networkNode(1, "access"), networkNode(2, "core")
	networkCable(edge, "GE1/0/1", core, "GE1/0/1")
	v, o := maintenanceFixture(edge, core)
	o.PreviousNetwork, o.Previous = o.Network, v
	if r := simulate(t, v, edge, "GE1/0/1", o); r.Comparison != "unverified" || !slices.Contains(r.Gaps, "time_not_advanced") {
		t.Fatal(r)
	}
	replaced := networkNode(1, "access")
	replaced.Identity.ID = "replacement"
	o.Previous = networkView(replaced)
	if r := simulate(t, v, edge, "GE1/0/1", o); !slices.Contains(r.Gaps, "device_changed") {
		t.Fatal(r)
	}
}

func TestMaintenanceComparesObservedPathsOnly(t *testing.T) {
	t.Parallel()
	build := func(delta time.Duration) (*View, *swtele.Device, MaintenanceOptions) {
		e, c := networkNode(1, "access"), networkNode(2, "core")
		for _, d := range []*swtele.Device{e, c} {
			d.Observed = d.Observed.Add(delta)
			for k := range d.Collected {
				d.Collected[k] = d.Observed
			}
		}
		networkCable(e, "GE1/0/1", c, "GE1/0/1")
		v, o := maintenanceFixture(e, c)
		return v, e, o
	}
	before, _, _ := build(0)
	before.Ledger.Batch = "prior"
	before.Manifest.Batch = "prior"
	now, edge, opts := build(10 * time.Minute)
	opts.Previous, opts.PreviousNetwork = before, opts.Network
	m := simulate(t, now, edge, "GE1/0/1", opts)
	if m.Comparison != "observed_unchanged" || m.Paths[0].Previous != "reachable" || m.Paths[0].State != "lost" || m.ServiceVerified {
		t.Fatalf("projected loss replaced observation %+v", m)
	}
	now.latestAtOpen = "later"
	opts.Now = opts.Now.Add(24 * time.Hour)
	m = simulate(t, now, edge, "GE1/0/1", opts)
	if !m.Historical || m.Comparison != "observed_unchanged" {
		t.Fatalf("historical evidence evaluated as current %+v", m)
	}
	edge.Collect(swtele.DimNeighbors, before.Ledger.At)
	if m = simulate(t, now, edge, "GE1/0/1", opts); m.Comparison != "unverified" {
		t.Fatalf("inherited peer clock %+v", m)
	}
}
