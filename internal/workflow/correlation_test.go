package workflow

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
)

func TestCommonCausesRequireSameRuleTimeAndAffectedPort(t *testing.T) {
	t.Parallel()
	core, a, b := networkNode(1, "core"), networkNode(2, "access"), networkNode(3, "access")
	networkCable(core, "GE1/0/1", a, "GE1/0/2")
	networkCable(core, "GE1/0/2", b, "GE1/0/3")
	v := networkView(core, a, b)
	issue := func(key, port string, d *swtele.Device) alert.Record {
		x := alert.Issue{Key: key, Mgmt: d.Identity.Mgmt.String(), Port: port, ObservedAt: d.Observed, Rule: "counters.error_growth"}
		return alert.Record{Issue: x}
	}
	in := DutyInput{
		Devices: v.Ledger.Devices(), Matches: func(alert.Issue) bool { return true },
		Records: []alert.Record{issue("b", "GE1/0/3", b), issue("a", "GE1/0/2", a), issue("unrelated", "GE1/0/7", a)},
	}
	in.Review = &Review{Index: make(map[string]int)}
	for j, r := range in.Records {
		in.Review.Index[r.Key] = j
		in.Review.Ranked = append(in.Review.Ranked, Ranked{Issue: r.Issue})
	}
	before := slices.Clone(in.Records)
	current := v.Duty(in)
	if current.Summary.Total != 3 || len(current.Items) != 3 || current.Items[2].Key != "unrelated" {
		t.Fatalf("correlation must leave independent incidents visible: %+v", current)
	}
	historical := in
	historical.Historical = true
	if past := v.Duty(historical); len(past.Candidates) != 0 || len(past.Items) != 3 {
		t.Fatal(past)
	}
	muted := in
	muted.OnlyMuted = true
	if quiet := v.Duty(muted); len(quiet.Candidates) != 0 || len(quiet.Items) != 0 {
		t.Fatal(quiet)
	}
	got := current.Candidates
	if len(got) != 1 || got[0].Mgmt != core.Identity.Mgmt.String() || !slices.Equal(got[0].Examples, []string{"a", "b"}) ||
		got[0].Devices != 2 || in.Records[0].Key != "b" || len(in.Records) != len(before) {
		t.Fatal(got)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*DutyInput)
	}{
		{"absent from selection", func(i *DutyInput) { i.Devices = []*swtele.Device{a, b} }},
		{"independent failure", func(i *DutyInput) { i.Records[0].Rule = "health.cpu" }},
		{"silenced", func(i *DutyInput) { i.Records[0].SilenceID = "maintenance" }},
		{"stale", func(i *DutyInput) { i.Records[0].ObservedAt = core.Observed.Add(-time.Hour) }},
		{"another generation", func(i *DutyInput) { i.Records[0].Generation = "other" }},
		{"another port", func(i *DutyInput) { i.Records[0].Port = "GE1/0/9" }},
		{"entire window", func(i *DutyInput) {
			i.Records[0].ObservedAt = core.Observed.Add(-40 * time.Second)
			i.Records[1].ObservedAt = core.Observed.Add(40 * time.Second)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			trial := in
			trial.Records = slices.Clone(before)
			tc.mutate(&trial)
			if x := v.CommonCauses(trial); len(x) != 0 {
				t.Fatal(x)
			}
		})
	}
}

// Among 10,000 distinct alerts only 100 are on the affected uplinks.
// Include all 100 independent access switches in a single candidate.
func BenchmarkCommonCauses(b *testing.B) {
	core := networkNode(1, "core")
	devices := []*swtele.Device{core}
	in := DutyInput{Matches: func(alert.Issue) bool { return true }}
	for n := range 100 {
		d := networkNode(byte(n+2), "access")
		devices = append(devices, d)
		networkCable(core, "GE1/0/"+strconv.Itoa(n+1), d, "GE1/0/1")
		addr, generation := d.Identity.Mgmt.String(), swtele.ObservationKey(d.Identity)
		for k := range 100 {
			port := "GE1/0/" + strconv.Itoa(k+1)
			d.Interfaces.Ensure(port).Kind = swtele.KindPhysical
			in.Records = append(in.Records, alert.Record{
				Key: addr + "/" + port, Mgmt: addr, Generation: generation, Port: port, Rule: "counters.error_growth", ObservedAt: d.Observed,
			})
		}
	}
	v := networkView(devices...)
	in.Devices = v.Ledger.Devices()
	b.ReportAllocs()
	for b.Loop() {
		if c := v.CommonCauses(in); len(c) != 1 || c[0].Devices != 100 || len(c[0].Examples) != candidateLimit {
			b.Fatalf("expected one common upstream, got %+v", c)
		}
	}
}
