package workflow_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/priority"
	"github.com/gatework/swtele/topology"
)

const outagePort = "GE1/0/1"

func outageView(at int64, prior *workflow.View, modify func(*swtele.Device)) *workflow.View {
	when := time.Unix(at, 0).UTC()
	devs := make([]*swtele.Device, 2)
	for i, role := range []string{"access", "core"} {
		d := swtele.New(device.Device{ID: role, Role: role, Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}, when)
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, when)
		}
		p := d.Interfaces.Ensure(outagePort)
		p.Kind, p.Admin, p.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateDown
		if prior == nil {
			p.Oper = swtele.StateUp
		}
		devs[i] = d
	}
	if prior == nil {
		for i, d := range devs {
			d.Neighbors = []swtele.Neighbor{{LocalPort: outagePort, Port: outagePort, Protocol: "lldp", MgmtAddr: devs[1-i].Identity.Mgmt}}
		}
	}
	if modify != nil {
		modify(devs[0])
	}
	l := ledger.New("current", when, devs)
	v := &workflow.View{Ledger: l, Graph: topology.Build(l)}
	return v.WithPrevious(prior)
}

func outageReview(t *testing.T, v *workflow.View) *workflow.Review {
	t.Helper()
	input, err := v.Assess(t.Context(), assess.Policy{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.ReviewIssues("lab", priority.Policy{}, input)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func firstOutage(t *testing.T) (*workflow.View, alert.Record) {
	t.Helper()
	prior := outageView(1, nil, nil)
	v := outageView(2, prior, nil)
	r := outageReview(t, v)
	at := time.Unix(2, 0).UTC()
	s := alert.Snapshot{}
	for _, x := range alert.Evaluate(s, r.Round(s, "lost", at, at, alert.Policy{})) {
		if x.Device == "access" && x.Rule == string(priority.LinkDown) {
			if x.Priority != priority.P0 || x.Group == "" || !outageReview(t, prior).Cleared(x.Issue, true) {
				t.Fatalf("unverified initial outage: %+v", x)
			}
			return v, x
		}
	}
	t.Fatal("lost reciprocal link absent from first DOWN batch")
	return nil, alert.Record{}
}

func TestRetainedOutageAfterNeighborsExpire(t *testing.T) {
	t.Parallel()
	prior, prev := firstOutage(t)
	s := alert.Snapshot{Active: map[string]alert.Record{prev.Key: prev}}
	at := time.Unix(3, 0).UTC()
	s.Silences = []alert.Silence{{
		ID: "maintenance", Device: prev.Device, Port: prev.Port, Rule: prev.Rule, Generation: prev.Generation,
		Reason: "scheduled work", Actor: "operator", Start: at, CreatedAt: at, End: at.Add(time.Hour),
	}}
	v := outageView(3, prior, nil)
	r := outageReview(t, v)
	if _, ok := r.Index[prev.Key]; ok {
		t.Fatal("missing LLDP must not produce a new sole-uplink judgment")
	}
	r.RetainOutages(s)
	r.RetainOutages(s)
	i, ok := r.Index[prev.Key]
	if !ok || r.Cleared(prev.Issue, false) {
		t.Fatal("active outage disappeared with neighbor expiry")
	}
	x := r.Ranked[i]
	if x.Issue.Priority != priority.P0 || x.Issue.Group != "" || x.Issue.Primary || !x.Issue.ObservedAt.Equal(at) ||
		!strings.Contains(x.Rank.Impact, "待复核") {
		t.Fatalf("lost urgency or stale dependency: %+v", x)
	}
	records := alert.Evaluate(s, r.Round(s, "continued", at, at, alert.Policy{}))
	if len(records) != 1 || records[0].Disposition != alert.Silenced || records[0].Occurrences != 2 {
		t.Fatalf("maintenance not honored: %+v", records)
	}
	s.Active[prev.Key] = records[0]
	now := at.Add(2 * time.Hour)
	replay := alert.Evaluate(s, r.Round(s, "continued", at, now, alert.Policy{}))
	if len(replay) != 1 || replay[0].Disposition != alert.Repeat || replay[0].Occurrences != 2 {
		t.Fatalf("stale sample reminded after expiry: %+v", replay)
	}
	next := outageReview(t, outageView(now.Unix(), v, nil))
	next.RetainOutages(s)
	fresh := alert.Evaluate(s, next.Round(s, "renewed", now, now, alert.Policy{}))
	if len(fresh) != 1 || fresh[0].Disposition != alert.Notify || fresh[0].Occurrences != 3 {
		t.Fatalf("missing reminder on fresh continued outage: %+v", fresh)
	}
}

func TestRetainedOutageRequiresComparableSample(t *testing.T) {
	t.Parallel()
	prior, prev := firstOutage(t)
	for _, tc := range []struct {
		name string
		edit func(*swtele.Device)
	}{
		{"replaced", func(d *swtele.Device) { d.Identity.ID = "replacement" }},
		{"incomplete", func(d *swtele.Device) { d.Observe(swtele.DimInterfaces, evidence.StatusPartial) }},
		{"unknown", func(d *swtele.Device) { d.Interfaces.Get(outagePort).Oper = swtele.StateUnknown }},
		{"disabled", func(d *swtele.Device) { d.Interfaces.Get(outagePort).Admin = swtele.StateDown }},
		{"reconfigured", func(d *swtele.Device) {
			d.Interfaces.Get(outagePort).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
		}},
		{"stale", func(d *swtele.Device) { d.Collected[swtele.DimInterfaces] = time.Unix(1, 0) }},
		{"no sample time", func(d *swtele.Device) { delete(d.Collected, swtele.DimInterfaces) }},
		{"up", func(d *swtele.Device) { d.Interfaces.Get(outagePort).Oper = swtele.StateUp }},
		{"no proof", nil},
		{"wrong port", nil},
		{"undated up", func(d *swtele.Device) {
			d.Interfaces.Get(outagePort).Oper = swtele.StateUp
			delete(d.Collected, swtele.DimInterfaces)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			last := prev
			switch tc.name {
			case "no proof":
				last.Proof = nil
			case "wrong port":
				last.Port = "GE1/0/3"
			}
			s := alert.Snapshot{Active: map[string]alert.Record{prev.Key: last}}
			r := outageReview(t, outageView(3, prior, tc.edit))
			r.RetainOutages(s)
			if _, ok := r.Index[prev.Key]; ok || r.Cleared(last.Issue, false) != (tc.name == "up") {
				t.Fatalf("false reminder or recovery: %+v", r.Ranked)
			}
		})
	}
}
