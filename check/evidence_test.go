package check_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

func TestLinkEvidenceMustStillExplainTheSameFinding(t *testing.T) {
	t.Parallel()
	at := time.Unix(1, 0)
	a, b := dev(at), dev(at)
	b.Identity.Mgmt = netip.MustParseAddr("192.0.2.2")
	b.Identity.Name = "sw2"
	const port = "Eth1/1"
	for _, d := range []*swtele.Device{a, b} {
		i := d.Interfaces.Ensure(port)
		i.Kind, i.Oper, i.MTU = swtele.KindPhysical, swtele.StateUp, swtele.Some(1500)
		d.Collect(swtele.DimNeighbors, at)
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	}
	b.Interfaces.Get(port).MTU = swtele.Some(9000)
	a.Neighbors = []swtele.Neighbor{{LocalPort: port, System: b.Name(), Port: port}}
	b.Neighbors = []swtele.Neighbor{{LocalPort: port, System: a.Name(), Port: port}}
	cat, err := check.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := assess.NewEngine(cat, assess.Policy{}, assess.Options{})
	if err != nil {
		t.Fatal(err)
	}
	evaluate := func() (*check.Target, []assess.Finding) {
		t.Helper()
		l := ledger.New("batch", at, []*swtele.Device{a, b})
		target := &check.Target{Ledger: l, Graph: topology.Build(l), Device: a, MaxSkew: time.Minute}
		result, err := eng.Run(t.Context(), target, a.Coverage)
		if err != nil {
			t.Fatal(err)
		}
		return target, result.Findings
	}
	target, findings := evaluate()
	idx := slices.IndexFunc(findings, func(f assess.Finding) bool { return f.Rule == "link.mtu_mismatch" })
	if idx < 0 || !target.Comparable(findings[idx]) {
		t.Fatalf("baseline: %+v", findings)
	}
	f := findings[idx]
	test := func(want bool) {
		t.Helper()
		target, got := evaluate()
		if target.Comparable(f) != want || slices.ContainsFunc(got, func(x assess.Finding) bool { return x.Rule == f.Rule }) {
			t.Fatalf("comparable=%t, want %t; findings=%+v", target.Comparable(f), want, got)
		}
	}
	a.Collected[swtele.DimNeighbors] = at.Add(-45 * time.Second)
	b.Collected[swtele.DimInterfaces] = at.Add(45 * time.Second)
	test(false) // Every sample is close to at, but the full span exceeds a minute.
	a.Collected[swtele.DimNeighbors] = at
	b.Collected[swtele.DimInterfaces] = time.Time{}
	test(false)
	b.Collected[swtele.DimInterfaces] = at
	b.Interfaces.Get(port).Oper = swtele.StateDown
	test(false)
	b.Interfaces.Get(port).Oper = swtele.StateUp
	b.Neighbors[0].Port = "Eth1/2"
	test(false)
	b.Neighbors[0].Port = port
	b.Interfaces.Get(port).MTU = swtele.Some(1500)
	test(true)
}

func TestComparableRequiresTheOriginalObjectAndMeasurement(t *testing.T) {
	t.Parallel()
	d := dev(time.Unix(1, 0))
	target := &check.Target{Device: d}
	port := assess.NewSubject("device", d.Name()).Child("interface", "Eth1/1")
	i := d.Interfaces.Ensure(port.Key())
	i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
	f := assess.Finding{Subject: port, Rule: "link.half_duplex"}
	if target.Comparable(f) {
		t.Fatal("unknown duplex resolved a half-duplex finding")
	}
	i.Duplex = swtele.DuplexFull
	if !target.Comparable(f) {
		t.Fatal("full duplex was not comparable")
	}
	i.Oper = swtele.StateDown
	if target.Comparable(f) {
		t.Fatal("a down port was treated as recovered")
	}
	f.Rule = "new.rule"
	if target.Comparable(f) {
		t.Fatal("unrecognized rules must opt in to comparison")
	}
}

func TestCPURuleUsesAllValidWindows(t *testing.T) {
	t.Parallel()
	d := dev(time.Unix(1, 0))
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.System.CPU = []swtele.CPULoad{{Min5: swtele.Some(-100.), Min1: swtele.Some(98.)}}
	if got := run(t, d, nil)["health.cpu"]; got != 1 {
		t.Fatalf("one-minute sample lost: %d", got)
	}
}
