package check_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

func TestOpticalReadingEvidence(t *testing.T) {
	t.Parallel()
	d := dev(time.Unix(1000, 0))
	p := d.Interfaces.Ensure("GE1/0/1")
	p.Kind, p.Oper = swtele.KindPhysical, swtele.StateUp
	high := swtele.Reading{Value: swtele.Some(2.0), Th: swtele.Thresholds{HighAlarm: swtele.Some(1.0), LowWarn: swtele.Some(-6.0)}}
	p.Optics = &swtele.Transceiver{Present: true, Temp: high, Lanes: []swtele.Lane{
		{Index: 1, RxPower: high},
		{Index: 4, RxPower: swtele.Reading{Value: swtele.Some(-8.5), Th: swtele.Thresholds{LowWarn: swtele.Some(-9.0)}}},
	}}
	got := run(t, d, nil)
	for _, id := range []assess.RuleID{"optics.module", "optics.rx_power", "optics.lane_imbalance", "optics.rx_margin"} {
		if got[id] != 1 {
			t.Fatalf("expected %s finding: %v", id, got)
		}
	}
	cat, err := check.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	r, _ := cat.Lookup("optics.rx_power")
	findings, err := r.Evaluate(t.Context(), assess.Input[*check.Target]{Model: &check.Target{Device: d}})
	if err != nil || len(findings) != 1 || !strings.Contains(findings[0].Detail, "偏高") || findings[0].Expected != "<= 1.00 dBm" {
		t.Fatalf("high alarm direction or limit incorrect: %+v %v", findings, err)
	}

	p.Optics.DOM = swtele.DOMUnsupported
	got = run(t, d, nil)
	for id := range got {
		if strings.HasPrefix(string(id), "optics.") {
			t.Fatalf("stale readings on a module without DOM produced %s", id)
		}
	}
	p.Optics.DOM = swtele.DOMSupported
	d.Observe(swtele.DimInterfaces, evidence.StatusPartial)
	if run(t, d, nil)["optics.module"] != 0 {
		t.Fatal("module health used an incomplete port state")
	}
}

func TestOpticalLossChannelEvidence(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0)
	a, b := dev(at), dev(at)
	b.Identity.Name, b.Identity.Mgmt = "peer", netip.MustParseAddr("192.0.2.2")
	for _, pair := range [][2]*swtele.Device{{a, b}, {b, a}} {
		d, peer := pair[0], pair[1]
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
		d.Neighbors = []swtele.Neighbor{{LocalPort: "GE1/0/1", Port: "GE1/0/1", MgmtAddr: peer.Identity.Mgmt}}
		p := d.Interfaces.Ensure("GE1/0/1")
		p.Kind, p.Oper = swtele.KindPhysical, swtele.StateUp
		p.Optics = &swtele.Transceiver{Present: true}
	}
	l := ledger.New("test", at, []*swtele.Device{a, b})
	target := &check.Target{Device: a, Ledger: l, Graph: topology.Build(l)}
	cat, err := check.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := assess.NewEngine(cat, assess.Policy{}, assess.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		local, remote []int
		noDOM         bool
		want          int
	}{
		{[]int{1}, []int{1}, false, 1},
		{[]int{4}, []int{1}, false, 0},
		{[]int{2}, []int{2}, false, 0},
		{[]int{1, 4}, []int{1, 4}, false, 0},
		{[]int{1}, []int{1}, true, 0},
	} {
		x, y := a.Interfaces.Get("GE1/0/1").Optics, b.Interfaces.Get("GE1/0/1").Optics
		x.Lanes, y.Lanes = nil, nil
		for _, n := range tc.local {
			x.EnsureLane(n).RxPower.Value = swtele.Some(-22.0)
		}
		for _, n := range tc.remote {
			y.EnsureLane(n).TxPower.Value = swtele.Some(-1.0)
		}
		y.DOM = swtele.DOMSupported
		if tc.noDOM {
			y.DOM = swtele.DOMUnsupported
		}
		res, err := engine.Run(t.Context(), target, a.Coverage)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range res.Findings {
			if f.Rule == "optics.link_loss" {
				n++
				legacy := f
				legacy.Fields = slices.DeleteFunc(slices.Clone(f.Fields), func(field evidence.Field) bool { return field.Key == "loss_budget" })
				if len(legacy.Fields) == len(f.Fields) || !target.Comparable(legacy) {
					t.Error("legacy loss findings must remain comparable without the budget field")
				}
			}
		}
		if n != tc.want {
			t.Errorf("local=%v remote=%v noDOM=%v findings=%d want=%d", tc.local, tc.remote, tc.noDOM, n, tc.want)
		}
	}
}

func TestOpticalSerialEvidence(t *testing.T) {
	t.Parallel()
	at := time.Unix(3600, 0)
	previous, now := dev(at), dev(at.Add(time.Hour))
	for _, d := range []*swtele.Device{previous, now} {
		d.Observe(swtele.DimOpticsInv, evidence.StatusComplete)
		d.Collect(swtele.DimOpticsInv, d.Observed)
		p := d.Interfaces.Ensure("GE1/0/1")
		p.Optics = &swtele.Transceiver{Present: true, DOM: swtele.DOMUnsupported, Inventory: swtele.XcvrInventory{Serial: d.Observed.String()}}
	}
	if run(t, now, previous)["optics.swapped"] != 1 {
		t.Fatal("changed serial ignored on modules without diagnostics")
	}
	previous.Observe(swtele.DimOpticsInv, evidence.StatusPartial)
	if run(t, now, previous)["optics.swapped"] != 0 {
		t.Fatal("replacement reported against incomplete inventory")
	}
}
