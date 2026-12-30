package workflow

import (
	"math"
	"slices"
	"testing"
	"time"

	"github.com/gatework/swtele"
)

func groupedSwitch() *swtele.Device {
	d := networkNode(1, "distribution")
	a := swtele.Aggregate{Name: "Po1"}
	for _, p := range []string{"GE1/0/1", "GE1/0/2"} {
		i := d.Interfaces.Ensure(p)
		i.Admin, i.Oper, i.Kind, i.Aggregate = swtele.StateUp, swtele.StateUp, swtele.KindPhysical, a.Name
		i.Speed = swtele.Some[uint64](1_000_000_000)
		a.Members = append(a.Members, swtele.AggMember{Port: p, Selected: true, Status: "P"})
	}
	d.Aggregates = []swtele.Aggregate{a}
	return d
}

func TestRedundancyRequiresSelectedOperationalMembers(t *testing.T) {
	t.Parallel()
	d := groupedSwitch()
	query := func(state string, n int) {
		t.Helper()
		r := networkView(d).Redundancy(d, "GigabitEthernet1/0/2")
		if r.ResultStatus() != "ok" || len(r.Items) != 1 {
			t.Fatal(r)
		}
		x := r.Items[0]
		if x.State != state || x.Active == nil || *x.Active != n || x.Members != 2 ||
			x.CapacityBPS == nil || *x.CapacityBPS != uint64(n)*1_000_000_000 {
			t.Fatal(x)
		}
	}
	query("multiple", 2)
	for n, member := range d.Aggregates[0].Members {
		d.Interfaces.Get(member.Port).Oper = swtele.StateDown
		d.Aggregates[0].Members[n].Selected = false
		query([]string{"degraded", "lost"}[n], 1-n)
	}
}

func TestRedundancyUncertainCapacity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, gap string
		mutate    func(*swtele.Device)
	}{
		{"unmeasured speed", "capacity_unknown", func(d *swtele.Device) { d.Interfaces.Get("GE1/0/1").Speed = swtele.Opt[uint64]{} }},
		{"partner not distributing", "capacity_unknown", func(d *swtele.Device) { d.Aggregates[0].Members[1].PartnerFlags = "ACDE" }},
		{"overflow", "capacity_unknown", func(d *swtele.Device) { d.Interfaces.Get("GE1/0/1").Speed = swtele.Some[uint64](math.MaxUint64) }},
		{"duplicate", "member_state_unknown", func(d *swtele.Device) { d.Aggregates[0].Members[1].Port = "GigabitEthernet1/0/1" }},
		{"selected but down", "member_state_unknown", func(d *swtele.Device) { d.Interfaces.Get("GE1/0/1").Oper = swtele.StateDown }},
		{"timing mismatch", "member_state_unknown", func(d *swtele.Device) { d.Collect(swtele.DimInterfaces, d.Observed.Add(-2*time.Minute)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := groupedSwitch()
			tc.mutate(d)
			r := networkView(d).Redundancy(d, "Port-channel1")
			if len(r.Items) != 1 || !slices.Contains(r.Gaps, tc.gap) || r.Items[0].CapacityBPS != nil ||
				(tc.gap == "member_state_unknown") != (r.Items[0].Active == nil) {
				t.Fatal(r)
			}
		})
	}
}

func TestStackRedundancyIsPerLogicalPort(t *testing.T) {
	t.Parallel()
	d := networkNode(1, "core")
	d.Stack = &swtele.Stack{
		Kind: swtele.StackIRF, Members: []swtele.Member{{ID: 1}, {ID: 2}},
		Links: []swtele.StackLink{
			{Member: 1, Port: 1, Interface: "GE1/0/1", State: swtele.StateUp},
			{Member: 1, Port: 1, Interface: "GE1/0/2", State: swtele.StateDown},
			{Member: 2, Port: 1, Interface: "GE2/0/1", State: swtele.StateUp},
		},
	}
	r := networkView(d).Redundancy(d, "")
	if r.ResultStatus() != "ok" || len(r.Items) != 2 || r.Items[0].State != "degraded" ||
		r.Items[1].State != "single" || r.Items[0].CapacityBPS != nil {
		t.Fatal(r)
	}
	d.Stack.Links[0].State = swtele.StateUnknown
	x := networkView(d).Redundancy(d, "GE1/0/2")
	if x.ResultStatus() != "partial" || len(x.Items) != 1 || x.Items[0].State != "unknown" || x.Items[0].Active != nil {
		t.Fatal(x)
	}
}

func TestRedundancyCountsDistinctUpstreams(t *testing.T) {
	t.Parallel()
	core, access := networkNode(1, "core"), networkNode(2, "access")
	networkCable(core, "GE1/0/1", access, "GE1/0/2")
	networkCable(core, "GE1/0/3", access, "GE1/0/4")
	r := networkView(core, access).Redundancy(access, "")
	if r.ResultStatus() != "ok" || r.UpstreamPeers == nil || *r.UpstreamPeers != 1 {
		t.Fatal(r)
	}
	core.Neighbors = core.Neighbors[:1]
	r = networkView(core, access).Redundancy(access, "")
	if r.ResultStatus() != "partial" || r.UpstreamPeers != nil {
		t.Fatal(r)
	}
}
