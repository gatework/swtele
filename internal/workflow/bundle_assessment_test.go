package workflow

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func loadedBundle() *swtele.Device {
	d := groupedSwitch()
	d.Observe(swtele.DimRates, evidence.StatusComplete)
	d.Collect(swtele.DimRates, d.Observed)
	d.Aggregates[0].MinLinks = swtele.Some(1)
	for _, m := range d.Aggregates[0].Members {
		p := d.Interfaces.Get(m.Port)
		p.Speed = swtele.Some[uint64](10_000_000_000)
		p.Rates = swtele.Rates{Window: time.Minute, InBps: swtele.Some(2e9), OutBps: swtele.Some(6e9)}
	}
	return d
}

func TestBundleWithdrawal(t *testing.T) {
	t.Parallel()
	d := loadedBundle()
	v := networkView(d)
	r := v.MaintenanceBundle(d, "Port-channel1", "GigabitEthernet1/0/1")
	if len(r.Gaps)+len(r.Risks) > 0 || r.ActiveBefore == nil || *r.ActiveBefore != 2 || *r.ActiveAfter != 1 ||
		*r.CapacityBefore != 20e9 || *r.CapacityAfter != 10e9 || *r.InBPS != 4e9 || *r.OutBPS != 12e9 || r.WindowSeconds != 60 {
		t.Fatalf("unexpected withdrawal %+v", r)
	}
	if len(d.Aggregates[0].Members) != 2 || !d.Aggregates[0].Members[0].Selected {
		t.Fatal("what-if mutated the published ledger")
	}
	d.Aggregates[0].MinLinks = swtele.Some(2)
	r = v.MaintenanceBundle(d, "Po1", "GE1/0/2")
	if !slices.Contains(r.Risks, "min_links") || r.MinLinks == nil || *r.MinLinks != 2 || *r.ActiveAfter != 1 {
		t.Fatal(r)
	}
	r = v.MaintenanceBundle(d, "Po1", "Po1")
	if *r.ActiveAfter != 0 || r.CapacityAfter == nil || *r.CapacityAfter != 0 {
		t.Fatal(r)
	}
	r = v.MaintenanceBundle(d, "Po1", "GE2/0/9")
	if r.ActiveAfter != nil || !slices.Contains(r.Gaps, "member_state_unknown") {
		t.Fatal("unrelated port accepted")
	}
}

func TestBundleDemandCoverage(t *testing.T) {
	t.Parallel()
	d := loadedBundle()
	v := networkView(d)
	read := func() BundleAssessment { return v.MaintenanceBundle(d, "Po1", "GE1/0/1") }
	i := d.Interfaces.Get("GE1/0/2")
	i.Rates.InBps = swtele.Opt[float64]{}
	if r := read(); r.InBPS != nil || *r.OutBPS != 12e9 || !slices.Contains(r.Gaps, "rates_incomplete") {
		t.Fatal(r)
	}
	i.Rates.Window = 5 * time.Minute
	if r := read(); r.OutBPS != nil || r.InBPS != nil {
		t.Fatal("different windows added")
	}
	logical := d.Interfaces.Ensure("Po1")
	logical.Kind, logical.Admin, logical.Oper = swtele.KindAggregate, swtele.StateUp, swtele.StateUp
	logical.Rates = swtele.Rates{Window: time.Minute, InBps: swtele.Some(0.0), OutBps: swtele.Some(8e9)}
	if r := read(); r.InBPS == nil || *r.InBPS != 0 || r.OutBPS == nil || *r.OutBPS != 8e9 {
		t.Fatal("logical and physical samples double counted")
	}
	d.Collect(swtele.DimRates, d.Observed.Add(-2*time.Minute))
	if r := read(); r.InBPS != nil || r.OutBPS != nil || !slices.Contains(r.Gaps, "rates_incomplete") {
		t.Fatal("skewed rates accepted")
	}
}

func TestBundleSurvivorEvidence(t *testing.T) {
	t.Parallel()
	d := loadedBundle()
	v := networkView(d)
	a := &d.Aggregates[0]
	a.Mode = swtele.AggLACP
	a.MinLinks = swtele.Opt[int]{}
	read := func() BundleAssessment { return v.MaintenanceBundle(d, "Po1", "GE1/0/1") }
	if r := read(); !slices.Contains(r.Gaps, "lacp_unverified") || !slices.Contains(r.Gaps, "min_links_unknown") {
		t.Fatal(r)
	}
	a.Members[1].Flags = "ACDEF"
	a.Members[1].PartnerFlags = "ACDE"
	if r := read(); !slices.Contains(r.Risks, "lacp_unhealthy") || r.CapacityAfter != nil || *r.ActiveAfter != 1 {
		t.Fatal(r)
	}
	a.Members[1].PartnerFlags = "CDEF"
	d.Observe(swtele.DimOptics, evidence.StatusComplete)
	d.Collect(swtele.DimOptics, d.Observed)
	i := d.Interfaces.Get("GE1/0/2")
	i.Optics = &swtele.Transceiver{Present: true, Lanes: []swtele.Lane{{RxPower: swtele.Reading{Value: swtele.Some(swtele.NoLight)}}}}
	if r := read(); !slices.Contains(r.Risks, "survivor_quality") {
		t.Fatal(r)
	}
	i.Optics.DOM = swtele.DOMUnsupported
	if r := read(); slices.Contains(r.Risks, "survivor_quality") {
		t.Fatal("placeholder treated as optical failure")
	}
	d.Stack = &swtele.Stack{Kind: swtele.StackIRF, Members: []swtele.Member{{ID: 1}, {ID: 2}}}
	member := a.Members[1]
	member.Port = "GE2/0/1"
	port := d.Interfaces.Ensure(member.Port)
	*port = *i
	port.Name = member.Port
	a.Members = append(a.Members, member)
	if r := v.MaintenanceBundle(d, "Po1", member.Port); r.ActiveAfter == nil || *r.ActiveAfter != 2 || !slices.Contains(r.Risks, "irf_concentrated") {
		t.Fatal(r)
	}
}

func TestStackWithdrawalNeedsReciprocity(t *testing.T) {
	t.Parallel()
	d := networkNode(1, "core")
	d.Stack = &swtele.Stack{Kind: swtele.StackIRF, Members: []swtele.Member{{ID: 1}, {ID: 2}},
		Links: []swtele.StackLink{{Member: 1, Interface: "GE1/0/1", State: swtele.StateUp}, {Member: 1, Interface: "GE1/0/2", State: swtele.StateUp}},
		Topology: []swtele.StackAdjacency{
			{Member: 1, Port: 1, State: swtele.StateUp, Neighbor: swtele.Some(2)},
			{Member: 2, Port: 2, State: swtele.StateUp, Neighbor: swtele.Some(1)},
			{Member: 1, Port: 2, State: swtele.StateDown},
			{Member: 2, Port: 1, State: swtele.StateDown},
		}}
	v := networkView(d)
	r := v.Redundancy(d, "")
	if len(r.Items) != 2 || r.Items[0].Port == "" || r.Items[0].Active != nil || !slices.Contains(r.Gaps, "stack_links_incomplete") {
		t.Fatal(r)
	}
	check := func(want swtele.Opt[bool]) {
		t.Helper()
		got, ok := v.StackWithdrawal(d, "GE1/0/1")
		if !ok || (got != nil) != want.OK || got != nil && *got != want.V {
			t.Fatalf("split=%v applicable=%v want=%v", got, ok, want)
		}
	}
	check(swtele.Opt[bool]{})
	d.Stack.Links[0].Port, d.Stack.Links[1].Port = 1, 1
	check(swtele.Some(false))
	d.Stack.Links[1].State = swtele.StateDown
	check(swtele.Some(true))
	d.Stack.Topology[2].State, d.Stack.Topology[2].Neighbor = swtele.StateUp, swtele.Some(2)
	check(swtele.Opt[bool]{})
	d.Stack.Topology[3].State, d.Stack.Topology[3].Neighbor = swtele.StateUp, swtele.Some(1)
	check(swtele.Some(false))
	d.Observe(swtele.DimStack, evidence.StatusPartial)
	check(swtele.Opt[bool]{})
}

func TestBundleMemberQualityComparedToSameInterface(t *testing.T) {
	t.Parallel()
	current, prior := loadedBundle(), loadedBundle()
	const port = "GE1/0/2"
	for n, d := range []*swtele.Device{current, prior} {
		d.Observed = d.Observed.Add(-time.Duration(n) * time.Minute)
		for _, dim := range []evidence.Dimension{swtele.DimCounters, swtele.DimFlap} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
		d.Interfaces.Get(port).Counters.CRC = swtele.Some[uint64](1000)
	}
	old := networkView(prior)
	old.Ledger.Batch = "previous"
	now := networkView(current).WithPrevious(old)
	read := func(want string) {
		t.Helper()
		r := now.MaintenanceBundle(current, "Po1", "GE1/0/1")
		if want == "" && len(r.MemberRisks) > 0 || want != "" && (len(r.MemberRisks) != 1 || r.MemberRisks[0].Port != port || r.MemberRisks[0].Reason != want) {
			t.Fatalf("quality %+v want %q", r.MemberRisks, want)
		}
	}
	read("")
	i := current.Interfaces.Get(port)
	i.Counters.CRC.V++
	read("crc")
	i.Counters.SinceClear = swtele.Some(time.Second)
	read("")
	i.Flap.Since = swtele.Some(time.Second)
	read("flap")
	prior.System.Serial = "old"
	prior.Identity.ID = "replaced"
	read("")
}
