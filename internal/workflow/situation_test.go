package workflow

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/priority"
)

func TestCoveragePopulation(t *testing.T) {
	t.Parallel()
	a, b, c := networkNode(1, "core"), networkNode(2, "PRIVATE"), networkNode(3, "access")
	a.Identity.Site = "PRIVATE"
	v := networkView(a, b, c)
	v.Manifest.Failed = []string{"192.0.2.4"}
	v.Manifest.Unsupported = []string{"192.0.2.5"}
	b.Collect(swtele.DimInterfaces, a.Observed.Add(-time.Hour))
	c.Collected[swtele.DimInterfaces] = a.Observed.Add(time.Second)
	w := EvidenceWindow{Now: a.Observed, TTL: map[evidence.Dimension]time.Duration{swtele.DimInterfaces: time.Minute}}
	r, err := v.CoverageBySite(t.Context(), TelemetryFilter{Dimension: swtele.DimInterfaces}, w)
	if err != nil || r.Targets != 5 || r.Gaps != 4 || r.ResultStatus() != "partial" {
		t.Fatalf("population %+v %v", r, err)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "192.0.2.") {
		t.Fatal(string(raw), err)
	}
	for _, reason := range []string{"stale", "invalid_evidence_time", "unsupported", "observation_failed"} {
		if !strings.Contains(string(raw), reason) {
			t.Errorf("missing %s in %s", reason, raw)
		}
	}
	v.Manifest.Unsupported = nil
	v.Manifest.Refreshed = &ledger.Refreshed{Hosts: []string{"192.0.2.1"}, Dims: []evidence.Dimension{swtele.DimMAC}}
	r, err = v.CoverageBySite(t.Context(), TelemetryFilter{Dimension: swtele.DimInterfaces}, w)
	if err != nil || r.Targets != 1 || r.Items[0].Gaps["inherited"] != 1 || r.Items[0].Fresh != 0 {
		t.Fatal(r, err)
	}
}

func TestSituationObservationContinuity(t *testing.T) {
	t.Parallel()
	var views []*View
	for j := 3; j > 0; j-- {
		v, d := measurementGaugeView(strconv.Itoa(j), j*5)
		d.Identity.Name, d.Identity.Site = "PRIVATE", "PRIVATE"
		p := d.Interfaces.Get(measurePort)
		p.Counters.CRC = swtele.Some(uint64(j * 10))
		p.Optics.Inventory.Serial = "PRIVATE"
		p.Optics.EnsureLane(2).RxPower.Value = swtele.Some(-12 - float64(j))
		p.Rates.OutBps = swtele.Some(500 + float64(j)*50)
		views = append(views, v)
	}
	now := views[0]
	in := SituationInput{Section: "observations", History: views, Window: EvidenceWindow{Now: now.Ledger.At}, Compare: "2"}
	read := func(want ...string) {
		t.Helper()
		r, err := now.Situation(t.Context(), in)
		if err != nil || r.Total != len(want) || r.Summary.Watching != r.Total || r.Summary.Urgent+r.Summary.New+r.Summary.Worse != 0 {
			t.Fatalf("want %v: %+v %v", want, r, err)
		}
		r.Page(now, 0, r.Total)
		for j, i := range r.Items {
			if i.Metric != want[j] || i.Change != "observation" || i.Rounds != 3 || i.NextActions[0].Operation != "swtele.measurement" || i.NextActions[0].Arguments["compare"] != "2" {
				t.Fatal(i)
			}
		}
		raw, err := json.Marshal(r)
		if err != nil || strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "192.0.2.") {
			t.Fatal(string(raw), err)
		}
	}
	read("crc", "rx", "util")
	middle := views[1].Ledger.Devices()[0]
	p := middle.Interfaces.Get(measurePort)
	p.Rates.Window = time.Second
	read("crc", "rx")
	p.Optics.Inventory.Serial = "NEW"
	read("crc")
	p.Counters.CRC = swtele.Some[uint64](100)
	read()
	p.Counters.CRC = swtele.Some[uint64](20)
	middle.Identity.ID = "replacement"
	read()
	middle.Identity.ID = "core"
	middle.Acquisition = map[evidence.Dimension]cache.DimensionReceipt{swtele.DimCounters: {Source: cache.SourceReused}}
	read()
	middle.Acquisition = nil
	middle.Collected[swtele.DimCounters] = now.Ledger.Devices()[0].Observed
	read()
}

func situationStorm(n int) (*View, SituationInput) {
	a, d := networkNode(1, "core"), networkNode(2, "access")
	networkCable(a, "GE1/0/1", d, "GE1/0/2")
	a.Identity.Site, d.Identity.Site = "PRIVATE-A", "PRIVATE-B"
	v := networkView(a, d)
	cat, _ := v.ReviewIssues("lab", priority.Policy{}, nil)
	in := SituationInput{Section: "all", Current: cat, Window: EvidenceWindow{Now: v.Ledger.At}}
	add := func(node *swtele.Device, port string, level priority.Level, importance string) {
		key := strconv.Itoa(len(cat.Ranked))
		x := alert.Issue{Key: key, Generation: swtele.ObservationKey(node.Identity), Mgmt: node.Identity.Mgmt.String(), Rule: string(priority.LinkDown), Summary: "PRIVATE", Port: port, Priority: level}
		cat.Ranked = append(cat.Ranked, Ranked{Issue: x, Finding: assess.Finding{Rule: priority.LinkDown}, Rank: priority.Result{Importance: importance}})
		in.Decisions = append(in.Decisions, alert.Record{Issue: x})
	}
	for i := range n {
		add(d, "GE1/0/"+strconv.Itoa(i+1), priority.P3, "normal")
	}
	add(d, "GE1/0/2", priority.P1, "normal")
	add(a, "GE1/0/1", priority.P1, "critical")
	add(a, "GE1/0/3", priority.P0, "critical")
	return v, in
}

func TestSituationStorm(t *testing.T) {
	t.Parallel()
	v, in := situationStorm(10000)
	r, err := v.Situation(t.Context(), in)
	if err != nil || r.Summary.Urgent != 3 || r.Summary.Affected != 2 || r.Total != 10003 || r.Sites[0].SiteKey != SiteKey("PRIVATE-A") {
		t.Fatal(err, r.Summary)
	}
	r.Page(v, 0, 2)
	if r.Items[0].Priority != priority.P0 || r.Items[1].Role != "core" || r.Items[1].Impact.Devices != 1 {
		t.Fatal(r.Items)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "192.0.2.") {
		t.Fatal(string(raw), err)
	}
	in.Decisions[len(in.Decisions)-1].SilenceID = "PRIVATE"
	r, err = v.Situation(t.Context(), in)
	if err != nil || r.Summary.Silenced != 1 || r.Summary.Urgent != 2 || r.Items[0].Role != "core" || slices.ContainsFunc(r.Items, func(i SituationItem) bool { return i.Priority == priority.P0 }) {
		t.Fatal(r.Summary, err)
	}
}

func BenchmarkSituationStorm(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprintf("findings=%d", n), func(b *testing.B) {
			v, in := situationStorm(n)
			b.ReportAllocs()
			for b.Loop() {
				r, err := v.Situation(b.Context(), in)
				if err != nil {
					b.Fatal(err)
				}
				r.Page(v, 0, 20)
			}
		})
	}
}

func TestSituationAggregateContinuity(t *testing.T) {
	t.Parallel()
	var views []*View
	const name = "Bridge-Aggregation1"
	for j := 1; j <= 3; j++ {
		v, d := measurementGaugeView(strconv.Itoa(4-j), (4-j)*5)
		d.Observe(swtele.DimAggregates, evidence.StatusComplete)
		d.Collect(swtele.DimAggregates, d.Observed)
		a := swtele.Aggregate{Name: name}
		for k := 1; k <= 3; k++ {
			port := "GE1/0/" + strconv.Itoa(k)
			i := d.Interfaces.Ensure(port)
			i.Kind, i.Admin, i.Oper, i.Aggregate = swtele.KindPhysical, swtele.StateUp, swtele.StateUp, name
			a.Members = append(a.Members, swtele.AggMember{Port: port, Selected: k <= j, Status: "known"})
		}
		d.Aggregates = []swtele.Aggregate{a}
		views = append(views, v)
	}
	in := SituationInput{Section: "observations", History: views, Window: EvidenceWindow{Now: views[0].Ledger.At}}
	r, err := views[0].Situation(t.Context(), in)
	if err != nil || r.Total != 1 || r.Items[0].Metric != "active_members" || r.Items[0].Rounds != 3 {
		t.Fatal(r, err)
	}
	r.Page(views[0], 0, 1)
	if r.Items[0].NextActions[0].Operation != "swtele.redundancy" {
		t.Fatal(r.Items)
	}
	views[1].Ledger.Devices()[0].Aggregates[0].Members[2].Status = ""
	if r, err = views[0].Situation(t.Context(), in); err != nil || r.Total != 0 {
		t.Fatalf("ambiguous member made a trend: %+v %v", r, err)
	}
}
