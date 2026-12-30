package check_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestActiveIRFMemberPlacement(t *testing.T) {
	t.Parallel()
	d := dev(time.Unix(100, 0))
	d.Observe(swtele.DimAggregates, evidence.StatusComplete)
	d.Collect(swtele.DimAggregates, d.Observed)
	d.Stack = &swtele.Stack{Kind: swtele.StackIRF, Members: []swtele.Member{{ID: 1}, {ID: 2}}}
	a := swtele.Aggregate{Name: "BAGG1"}
	for _, p := range []string{"GE1/0/1", "GE1/0/2", "GE2/0/1"} {
		i := d.Interfaces.Ensure(p)
		i.Kind, i.Admin, i.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
		a.Members = append(a.Members, swtele.AggMember{Port: p, Selected: true, Status: "S"})
	}
	d.Aggregates = []swtele.Aggregate{a}
	assert := func(runtime, configured int) {
		t.Helper()
		got := run(t, d, nil)
		if got["lag.active_same_member"] != runtime || got["lag.same_member"] != configured {
			t.Fatalf("runtime=%d configured=%d findings=%v", runtime, configured, got)
		}
	}
	assert(0, 0)
	d.Interfaces.Get("GE2/0/1").Oper = swtele.StateDown
	assert(0, 0) // selection disagrees with link
	d.Aggregates[0].Members[2].Selected = false
	assert(1, 0)
	d.Aggregates[0].Members = d.Aggregates[0].Members[:2]
	assert(0, 1)
	d.Aggregates[0].Members[0].Port = "GE1/1" // slot number cannot establish an IRF unit
	assert(0, 0)
}

func TestLACPPartnerEvidence(t *testing.T) {
	t.Parallel()
	d := dev(time.Unix(100, 0))
	d.Observe(swtele.DimAggregates, evidence.StatusComplete)
	d.Interfaces.Ensure("GE1/0/1").Oper = swtele.StateUp
	d.Aggregates = []swtele.Aggregate{{Name: "Po1", Mode: swtele.AggLACP, Members: []swtele.AggMember{{Port: "GE1/0/1", Selected: true, PartnerFlags: "ACDE"}}}}
	if run(t, d, nil)["lag.lacp_state"] != 1 {
		t.Fatal("unhealthy remote state hidden by missing local flags")
	}
	d.Aggregates[0].Members[0].Flags = "CDEF"
	d.Aggregates[0].Members[0].PartnerFlags = "ACDEF"
	if run(t, d, nil)["lag.lacp_state"] != 0 {
		t.Fatal("passive but synchronized member reported unhealthy")
	}
}
