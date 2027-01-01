package workflow

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// Different names and crossed cables make matching peers by name or
// member order incorrect. Only the advertisements identify the other end.
func pairedSwitches() (*swtele.Device, *swtele.Device) {
	edge, core := loadedBundle(), networkNode(2, "core")
	a := &edge.Aggregates[0]
	a.Mode, a.SystemID = swtele.AggLACP, "0200-0000-0001"
	b := swtele.Aggregate{Name: "Po77", Mode: swtele.AggLACP, MinLinks: swtele.Some(1), SystemID: "0200-0000-0002"}
	core.Observe(swtele.DimRates, evidence.StatusComplete)
	core.Collect(swtele.DimRates, core.Observed)
	for n, remote := range []string{"GE2/0/4", "GE2/0/3"} {
		local := &a.Members[n]
		networkCable(edge, local.Port, core, remote)
		local.Flags, local.PartnerFlags = "CDEF", "CDEF"
		local.LocalPort, local.PartnerPort, local.PartnerID = []string{"1", "2"}[n], []string{"4", "3"}[n], b.SystemID
		localPort := edge.Interfaces.Get(local.Port)
		localPort.Rates.OutBps = swtele.Some(2e9)
		remotePort := core.Interfaces.Get(remote)
		remotePort.Speed, remotePort.Aggregate, remotePort.Rates = localPort.Speed, b.Name, localPort.Rates
		b.Members = append(b.Members, swtele.AggMember{Port: remote, Selected: true, Status: "P", Flags: "CDEF", PartnerFlags: "CDEF", LocalPort: local.PartnerPort, PartnerPort: local.LocalPort, PartnerID: a.SystemID})
	}
	edge.Interfaces.Ensure(a.Name).Kind = swtele.KindAggregate
	core.Interfaces.Ensure(b.Name).Kind = swtele.KindAggregate
	core.Aggregates = []swtele.Aggregate{b}
	return edge, core
}

func TestMaintenancePeerMinimum(t *testing.T) {
	t.Parallel()
	edge, core := pairedSwitches()
	core.Aggregates[0].MinLinks = swtele.Some(2)
	v, o := maintenanceFixture(edge, core)
	m := simulate(t, v, edge, "GE1/0/1", o)
	if m.Lost != 1 || m.Verdict != "loss" || m.PeerGroup != "Po77" || m.PeerPort != "GE2/0/4" || m.PeerDeviceKey != swtele.ObservationKey(core.Identity) ||
		m.PeerBundle == nil || *m.PeerBundle.ActiveBefore != 2 || *m.PeerBundle.ActiveAfter != 1 || *m.PeerBundle.MinLinks != 2 || *m.Bundle.MinLinks != 1 ||
		m.EffectiveCapacityAfter == nil || *m.EffectiveCapacityAfter != 0 || !slices.Contains(m.Risks, "peer_min_links") || slices.Contains(m.Risks, "min_links") {
		t.Fatalf("peer threshold not enforced: %+v", m)
	}
	raw, err := json.Marshal(m)
	if err != nil || strings.Contains(string(raw), "192.0.2.") || strings.Contains(string(raw), "0200-") {
		t.Fatalf("maintenance report leaked a raw identifier: %s", raw)
	}
	core.Aggregates[0].MinLinks = swtele.Some(1)
	if m = simulate(t, v, edge, "GE1/0/1", o); m.Lost != 0 || m.Degraded != 1 || m.EffectiveCapacityAfter == nil || *m.EffectiveCapacityAfter != 10e9 || len(m.Gaps) > 0 {
		t.Fatalf("surviving paired member: %+v", m)
	}
	if m = simulate(t, v, edge, "Po1", o); m.Lost != 1 || *m.PeerBundle.ActiveAfter != 0 {
		t.Fatalf("whole group did not remove both ends: %+v", m)
	}
}

func TestMaintenancePeerGaps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, gap string
		edit      func(*swtele.Device)
	}{
		{"unknown threshold", "peer_min_links_unknown", func(d *swtele.Device) { d.Aggregates[0].MinLinks = swtele.Opt[int]{} }},
		{"one way", "peer_bundle_unverified", func(d *swtele.Device) { d.Neighbors = d.Neighbors[:1] }},
		{"different system", "peer_bundle_conflict", func(d *swtele.Device) { d.Aggregates[0].SystemID = "0200-0000-0099" }},
		{"different LACP port", "peer_bundle_conflict", func(d *swtele.Device) { d.Aggregates[0].Members[1].PartnerPort = "77" }},
		{"incomplete state", "peer_bundle_unverified", func(d *swtele.Device) { d.Observe(swtele.DimAggregates, evidence.StatusPartial) }},
		{"skewed observation", "peer_bundle_unverified", func(d *swtele.Device) { d.Collect(swtele.DimAggregates, d.Observed.Add(-3*time.Minute)) }},
		{"missing flags", "peer_lacp_unverified", func(d *swtele.Device) { d.Aggregates[0].Members[1].Flags = "" }},
		{"conflicting selection", "peer_bundle_conflict", func(d *swtele.Device) { d.Aggregates[0].Members[1].Selected = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			edge, core := pairedSwitches()
			tc.edit(core)
			v, o := maintenanceFixture(edge, core)
			m := simulate(t, v, edge, "GE1/0/1", o)
			if m.Lost != 0 || m.Unknown == 0 || m.EffectiveCapacityAfter != nil || !slices.Contains(m.Gaps, tc.gap) {
				t.Fatalf("missing peer evidence became a determinate result: %+v", m)
			}
		})
	}
}

func TestMaintenancePeerCapacity(t *testing.T) {
	t.Parallel()
	edge, core := pairedSwitches()
	v, o := maintenanceFixture(edge, core)
	survivor := core.Interfaces.Get("GE2/0/3")
	survivor.Speed = swtele.Some[uint64](1e9)
	m := simulate(t, v, edge, "GE1/0/1", o)
	if m.EffectiveCapacityAfter == nil || *m.EffectiveCapacityAfter != 1e9 || *m.Bundle.CapacityAfter != 10e9 || !slices.Contains(m.Risks, "peer_out_overload") || m.Verdict != "overload" {
		t.Fatalf("wrong end-to-end line rate: %+v", m)
	}
	survivor.Speed = swtele.Opt[uint64]{}
	if m = simulate(t, v, edge, "GE1/0/1", o); m.EffectiveCapacityAfter != nil || !slices.Contains(m.Gaps, "peer_capacity_unknown") {
		t.Fatal("missing speed became a measured zero or a known capacity", m)
	}
	survivor.Speed = swtele.Some[uint64](10e9)
	core.Aggregates[0].Members[1].PartnerFlags = "CDE"
	if m = simulate(t, v, edge, "GE1/0/1", o); !slices.Contains(m.Risks, "peer_lacp_unhealthy") || m.EffectiveCapacityAfter != nil {
		t.Fatal("LACP partner was not distributing", m)
	}
	core.Aggregates[0].Members[1].PartnerFlags = "CDEF"
	edge.Aggregates[0].Members[1].Flags = "CDE"
	o.EachMember = true
	m = simulate(t, v, edge, "Po1", o)
	if len(m.MemberScenarios) != 2 {
		t.Fatalf("missing per-member simulations: %+v", m)
	}
	for _, row := range m.MemberScenarios {
		if row.Port == "GE1/0/1" && (row.EffectiveCapacityAfter != nil || row.CapacityAfter != nil || !slices.Contains(row.Risks, "lacp_unhealthy") || !slices.Contains(row.Gaps, "lacp_unverified")) {
			t.Fatalf("unhealthy local LACP survivor became a proven end-to-end capacity: %+v", row)
		}
	}
}

func TestMaintenanceBundleAlreadyDown(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, risk string
		edit       func(*swtele.Device, *swtele.Device)
	}{
		{"local status", "already_down", func(edge, _ *swtele.Device) { edge.Aggregates[0].Status = "SD" }},
		{"peer status", "peer_already_down", func(_, core *swtele.Device) { core.Aggregates[0].Status = "SM" }},
		{"peer protocol", "peer_already_down", func(_, core *swtele.Device) { core.Interfaces.Get("Po77").Protocol = swtele.StateDown }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			edge, core := pairedSwitches()
			v, o := maintenanceFixture(edge, core)
			tc.edit(edge, core)
			edge.Interfaces.Get("GE1/0/1").Rates.OutBps = swtele.Some(10e9)
			m := simulate(t, v, edge, "GE1/0/1", o)
			if m.Lost != 0 || m.Preexisting != 1 || m.EffectiveCapacityAfter != nil || !slices.Contains(m.Risks, tc.risk) || slices.Contains(m.Risks, "out_overload") {
				t.Fatalf("already-down group counted as forwarding: %+v", m)
			}
		})
	}
}

// The switches advertise matching totals but the slow interfaces are
// on different cables. Reversing the peer list rules out matching by index.
func asymmetricSwitches() (*swtele.Device, *swtele.Device) {
	edge, core := pairedSwitches()
	networkCable(edge, "GE1/0/3", core, "GE2/0/2")
	for _, d := range []*swtele.Device{edge, core} {
		a := &d.Aggregates[0]
		port, actor, partner := "GE1/0/3", "3", "2"
		if d == core {
			port, actor, partner = "GE2/0/2", "2", "3"
		}
		m := a.Members[0]
		m.Port, m.LocalPort, m.PartnerPort = port, actor, partner
		a.Members = append(a.Members, m)
		for _, member := range a.Members {
			i := d.Interfaces.Get(member.Port)
			i.Aggregate, i.Speed = a.Name, swtele.Some[uint64](10e9)
			i.Rates = swtele.Rates{Window: time.Minute, InBps: swtele.Some(0.25e9), OutBps: swtele.Some(0.25e9)}
		}
	}
	edge.Interfaces.Get("GE1/0/2").Speed = swtele.Some[uint64](1e9)
	core.Interfaces.Get("GE2/0/4").Speed = swtele.Some[uint64](1e9)
	edge.Interfaces.Get("GE1/0/3").Rates.OutBps = swtele.Some(3.5e9)
	core.Interfaces.Get("GE2/0/2").Rates.InBps = swtele.Some(3.5e9)
	slices.Reverse(core.Aggregates[0].Members)
	return edge, core
}

func TestMaintenanceCapacityFollowsConfirmedCables(t *testing.T) {
	t.Parallel()
	edge, core := asymmetricSwitches()
	v, o := maintenanceFixture(edge, core)
	m := simulate(t, v, edge, "GigabitEthernet1/0/3", o)
	if m.EffectiveCapacityBefore == nil || *m.EffectiveCapacityBefore != 12e9 || m.EffectiveCapacityAfter == nil ||
		*m.EffectiveCapacityAfter != 2e9 || *m.Bundle.CapacityAfter != 11e9 || *m.PeerBundle.CapacityAfter != 11e9 ||
		m.Verdict != "overload" || !slices.Contains(m.Risks, "out_overload") || !slices.Contains(m.Risks, "peer_in_overload") {
		t.Fatalf("mismatched speeds masked overload: %+v", m)
	}
	o.EachMember = true
	rows := simulate(t, v, edge, "Po1", o).MemberScenarios
	if len(rows) != 3 || rows[0].Port != "GE1/0/3" || rows[0].Verdict != "overload" ||
		rows[0].EffectiveCapacityAfter == nil || *rows[0].EffectiveCapacityAfter != 2e9 {
		t.Fatalf("the only overloaded withdrawal should be first: %+v", rows)
	}
	for _, row := range rows[1:] {
		if row.Verdict == "overload" || row.EffectiveCapacityAfter == nil || *row.EffectiveCapacityAfter != 11e9 {
			t.Fatalf("unexpected overload with the fast link remaining: %+v", row)
		}
	}
}

func TestMaintenanceCapacityRequiresBaselineLACP(t *testing.T) {
	t.Parallel()
	edge, core := pairedSwitches()
	core.Aggregates[0].Members[0].PartnerFlags = ""
	v, o := maintenanceFixture(edge, core)
	for _, port := range []string{"GE1/0/1", "Po1"} {
		m := simulate(t, v, edge, port, o)
		if m.EffectiveCapacityBefore != nil || !slices.Contains(m.Gaps, "peer_lacp_unverified") {
			t.Fatalf("%s: missing flags on a removed link fabricated baseline capacity: %+v", port, m)
		}
		if port == "GE1/0/1" && (m.EffectiveCapacityAfter == nil || *m.EffectiveCapacityAfter != 10e9 || m.Paths[0].After != "reachable") {
			t.Fatalf("missing flags on the removed link hid a verified survivor: %+v", m)
		}
	}
}

func TestMaintenanceCapacityBelowObservedMinimum(t *testing.T) {
	t.Parallel()
	edge, core := pairedSwitches()
	core.Aggregates[0].MinLinks = swtele.Some(3)
	v, o := maintenanceFixture(edge, core)
	m := simulate(t, v, edge, "GE1/0/1", o)
	if m.Preexisting != 1 || m.Lost != 0 || m.EffectiveCapacityBefore == nil || *m.EffectiveCapacityBefore != 0 ||
		m.EffectiveCapacityAfter == nil || *m.EffectiveCapacityAfter != 0 || !slices.Contains(m.Risks, "peer_already_down") ||
		slices.Contains(m.Risks, "last_member") {
		t.Fatalf("an unmet peer minimum was already blocking forwarding: %+v", m)
	}
}
