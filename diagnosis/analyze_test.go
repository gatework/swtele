package diagnosis

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
)

func sample(at time.Time, crc uint64) Sample {
	d := swtele.New(device.Device{Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	p := d.Interfaces.Ensure("GE1/0/1")
	p.Kind, p.Admin, p.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
	p.Counters.CRC = swtele.Some(crc)
	p.Optics = &swtele.Transceiver{Present: true, DOM: swtele.DOMUnsupported}
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimOptics} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	return Sample{Device: d, Coverage: d.Coverage, Port: p.Name}
}

func issue(host, port string, priorityLevel priority.Level, rule assess.RuleID) Issue {
	f := assess.Finding{Title: string(rule), Rule: rule, Fields: []evidence.Field{{Key: "mgmt", Value: host}}, Verify: []string{"hidden"}, Remediation: &assess.Remediation{Summary: "hidden"}}
	return Issue{Finding: f, Rank: priority.Result{Priority: priorityLevel, Port: port}}
}

func TestDiagnoseScopedPriorityAndSilence(t *testing.T) {
	t.Parallel()
	s := sample(time.Now(), 12)
	const host = "192.0.2.1"
	issues := []Issue{
		issue(host, "GE1/0/2", priority.P0, "link.down"),
		issue("192.0.2.2", s.Port, priority.P0, "link.down"),
		issue(host, s.Port, priority.P2, "flap.frequent"),
		issue(host, s.Port, priority.P2, "counters.error_growth"),
		issue(host, "GigabitEthernet1/0/1", priority.P1, "link.down"),
	}
	issues[4].Silenced = true
	report := Analyze(Request{Symptom: "loss"}, []Sample{s}, issues)
	if len(report.Issues) != 3 || !report.Issues[0].Silenced || report.Issues[1].Finding.Rule != "counters.error_growth" || report.Conclusion() != "link.down" {
		t.Fatalf("unrelated or reordered issues: %+v", report.Issues)
	}
	if report.Issues[0].Finding.Remediation != nil || report.Issues[0].Finding.Verify != nil || issues[4].Finding.Remediation == nil {
		t.Fatal("manual actions escaped or input finding was modified")
	}
	if len(report.Hypotheses) == 0 || report.Hypotheses[0].Counterevidence == "" || report.Hypotheses[0].Verify == "" {
		t.Fatal("cause without limits or verification")
	}
}

func TestDiagnoseEvidenceGapsAndCounterContinuity(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	cases := []struct {
		name                    string
		offset                  time.Duration
		previous                uint64
		complete                bool
		code, state, delta, gap string
	}{
		{"measured", time.Minute, 12, true, "crc", Observed, "0", ""},
		{"growth", time.Minute, 5, true, "crc", Observed, "7", ""},
		{"reset", time.Minute, 15, true, "crc", Unknown, "", "counter_reset"},
		{"reuse", 0, 5, true, "counters", Unknown, "", "baseline_unavailable"},
		{"partial", time.Minute, 5, false, "counters", Unknown, "", "baseline_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := sample(now, 12)
			s.Previous = sample(now.Add(-tc.offset), tc.previous).Device
			if !tc.complete {
				s.Previous.Observe(swtele.DimCounters, evidence.StatusPartial)
			}
			report := Analyze(Request{Symptom: "loss"}, []Sample{s}, nil)
			if !report.Incomplete() || !strings.Contains(report.Conclusion(), "证据不足") {
				t.Fatalf("overstated coverage: %s", report.Conclusion())
			}
			if !slices.ContainsFunc(report.Checks, func(c CheckResult) bool {
				return c.Dimension == swtele.DimCounters && c.Code == tc.code && c.State == tc.state &&
					c.DeltaText == tc.delta && c.Gap == tc.gap && c.Detail != ""
			}) {
				t.Fatalf("counter verdict: %+v", report.Checks)
			}
			if !slices.ContainsFunc(report.Checks, func(c CheckResult) bool { return c.Dimension == swtele.DimOptics && c.State == NotApplicable }) {
				t.Fatal("unsupported DOM should never be interpreted as dark")
			}
		})
	}
}

func TestDiagnoseCoverageMasksCurrentModel(t *testing.T) {
	t.Parallel()
	s := sample(time.Now(), 12)
	s.Coverage = s.Coverage.With(swtele.DimInterfaces, evidence.StatusFailed)
	p := s.Device.Interfaces.Get(s.Port)
	p.Oper = swtele.StateDown
	report := Analyze(Request{Symptom: "offline"}, []Sample{s}, nil)
	if report.Checks[0].State != Unknown || strings.Contains(report.Checks[0].Detail, "down") {
		t.Fatal("an older model leaked into a failed observation")
	}
	for _, symptom := range Symptoms() {
		dims := Request{Symptom: symptom, Device: true}.Dimensions()
		if slices.Contains(dims, swtele.DimConfig) || slices.Contains(dims, swtele.DimConfigBackup) {
			t.Fatal("runtime diagnosis requested configuration")
		}
	}
}

func BenchmarkDiagnoseSinglePort(b *testing.B) {
	s := sample(time.Now(), 40)
	issues := make([]Issue, 1024)
	for i := range issues {
		issues[i] = issue("192.0.2.1", "GE1/0/2", priority.P3, "link.down")
	}
	issues[0].Rank.Port = s.Port
	req := Request{Symptom: "loss"}
	b.ReportAllocs()
	for b.Loop() {
		if r := Analyze(req, []Sample{s}, issues); len(r.Issues) != 1 {
			b.Fatal("incorrect scope")
		}
	}
}

func TestSymptomAndHypothesisBoundaries(t *testing.T) {
	t.Parallel()
	s := sample(time.Now(), 1)
	issues := []Issue{}
	for _, id := range []assess.RuleID{"link.mtu_mismatch", "flap.logged", "capacity.utilization", "counters.error_growth", "link.allowed_vlans"} {
		issues = append(issues, issue("192.0.2.1", s.Port, priority.P2, id))
	}
	for symptom, want := range map[string]assess.RuleID{"slow": "capacity.utilization", "intermittent": "flap.logged", "loss": "counters.error_growth", "offline": "link.allowed_vlans"} {
		r := Analyze(Request{Symptom: symptom}, []Sample{s}, issues)
		if len(r.Hypotheses) != 3 || r.Issues[0].Finding.Rule != want {
			t.Fatalf("symptom %s: %+v", symptom, r)
		}
		for _, h := range r.Hypotheses {
			if h.Support == "" || h.Verify == "" || h.Counterevidence == "" {
				t.Fatalf("unsupported hypothesis: %+v", h)
			}
		}
	}
	r := Analyze(Request{Symptom: "loss"}, []Sample{s}, []Issue{issue("192.0.2.1", s.Port, priority.P3, "counters.error_history")})
	if len(r.Hypotheses) > 0 {
		t.Fatal("cumulative counter was used as an active cause")
	}
}

func TestIntermittentRequiresFreshUptimeEvidence(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	s := sample(now, 1)
	s.Previous = sample(now.Add(-time.Hour), 0).Device
	for _, d := range []*swtele.Device{s.Previous, s.Device} {
		d.Observe(swtele.DimVersion, evidence.StatusComplete)
		d.Collect(swtele.DimVersion, d.Observed)
	}
	s.Coverage = s.Device.Coverage
	s.Previous.System.Uptime = swtele.Some(24 * time.Hour)
	s.Device.System.Uptime = swtele.Some(20 * time.Minute)
	req := Request{Symptom: "intermittent"}
	r := Analyze(req, []Sample{s}, nil)
	if len(r.Hypotheses) != 1 || !strings.Contains(r.Hypotheses[0].Cause, "重启") {
		t.Fatalf("expected reboot hypothesis: %+v", r)
	}
	s.Device.Collected[swtele.DimVersion] = s.Previous.Observed
	r = Analyze(req, []Sample{s}, nil)
	if len(r.Hypotheses) != 0 {
		t.Fatal("replayed uptime inferred a reboot")
	}
}
