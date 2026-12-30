package workflow

import (
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/priority"
	"github.com/gatework/swtele/topology"
)

func TestImpactRequiresLocalLearningAndReciprocalEvidence(t *testing.T) {
	t.Parallel()
	at := time.Unix(10000, 0).UTC()
	port := "GE1/0/1"
	deviceAt := func(name, addr, peer string) *swtele.Device {
		d := swtele.New(device.Device{Name: name, Mgmt: netip.MustParseAddr(addr)}, at)
		d.Interfaces.Ensure(port).Kind = swtele.KindPhysical
		d.Neighbors = []swtele.Neighbor{{LocalPort: port, Port: port, System: peer, Protocol: "lldp"}}
		for _, dim := range []evidence.Dimension{swtele.DimMAC, swtele.DimInterfaces, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		return d
	}
	a := deviceAt("a", "192.0.2.1", "b")
	b := deviceAt("b", "192.0.2.2", "a")
	for n, kind := range []swtele.MACKind{swtele.MACDynamic, swtele.MACDynamic, swtele.MACRemote, swtele.MACBlocked, swtele.MACSystem} {
		a.L2.MACs = append(a.L2.MACs, swtele.MACEntry{Kind: kind, MAC: swtele.MAC{2, 0, 0, 0, 0, byte(max(n, 1))}, VLAN: 10 + n, Port: port})
	}
	l := ledger.New("test", at, []*swtele.Device{a, b})
	v := &View{Ledger: l, Graph: topology.Build(l), Manifest: ledger.Manifest{Devices: []string{"192.0.2.1", "192.0.2.2"}, ObservationSkew: time.Minute}}
	impact := v.Impact("192.0.2.1", port)
	if impact == nil || impact.Peers != 1 || impact.MACs == nil || *impact.MACs != 1 {
		t.Fatalf("impact: %+v", impact)
	}
	a.Collect(swtele.DimMAC, at.Add(-2*time.Minute))
	b.Collect(swtele.DimNeighbors, at.Add(-2*time.Minute))
	if x := v.Impact("192.0.2.1", port); x.Peers != 0 || x.MACs != nil {
		t.Fatalf("reused stale evidence: %+v", x)
	}
	v.Manifest.Failed = []string{"192.0.2.1"}
	if x := v.Impact("192.0.2.1", port); x != nil {
		t.Fatal(x)
	}
}

func dutyStorm(n int) (*View, DutyInput) {
	v := &View{Ledger: ledger.New("storm", time.Unix(1000, 0), nil)}
	in := DutyInput{Matches: func(alert.Issue) bool { return true }, Review: &Review{Index: map[string]int{}}}
	add := func(key, importance string, level priority.Level) {
		x := alert.Issue{Key: key, Mgmt: "192.0.2.1", Priority: level, Rule: "link.down"}
		in.Records = append(in.Records, alert.Record{Issue: x, Disposition: alert.Notify, Count: 1})
		in.Review.Index[key] = len(in.Review.Ranked)
		in.Review.Ranked = append(in.Review.Ranked, Ranked{Issue: x, Rank: priority.Result{Importance: importance}})
	}
	for i := range n {
		add(strconv.Itoa(i), "normal", priority.P3)
	}
	add("a", "normal", priority.P1)
	add("b", "critical", priority.P1)
	add("z", "high", priority.P0)
	return v, in
}

func TestDutyStormRanksCoreBeforeEqualPriority(t *testing.T) {
	t.Parallel()
	v, in := dutyStorm(10000)
	d := v.Duty(in)
	if d.Summary.Urgent != 3 || d.Summary.Deferred != 10000 || len(d.Items) != 3 || d.Items[0].Key != "z" || d.Items[1].Key != "b" {
		t.Fatalf("%+v", d.Summary)
	}
	before := d.Cursor
	in.Records[len(in.Records)-1].Disposition = alert.Silenced
	d = v.Duty(in)
	if before == d.Cursor || d.Summary.Silenced != 1 || d.Summary.Urgent != 2 {
		t.Fatal(d.Summary)
	}
}

func TestDutyStatusFollowsSelection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		view    string
		summary DutySummary
		want    string
	}{
		{"current", DutySummary{Urgent: 1}, "ok"},
		{"current", DutySummary{Urgent: 1, Pending: 1}, "partial"},
		{"historical", DutySummary{Unobserved: 1}, "partial"},
		{"decisions", DutySummary{Unobserved: 1}, "ok"},
	} {
		d := DutyReport{View: tc.view, Summary: tc.summary}
		if got := d.ResultStatus(); got != tc.want {
			t.Errorf("view %s, summary %+v: got %s, want %s", d.View, d.Summary, got, tc.want)
		}
	}
}

func BenchmarkDutyStorm(b *testing.B) {
	v, in := dutyStorm(10000)
	b.ReportAllocs()
	for b.Loop() {
		d := v.Duty(in)
		d.Page(v, 0, len(d.Items))
	}
}
