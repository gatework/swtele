package diagnosis

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
)

func TestMetricsForFinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		rule     assess.RuleID
		counters []string
		want     []string
	}{
		{"input", "counters.error_growth", []string{"input_errors"}, []string{"errors"}},
		{"multiple", "counters.error_growth", []string{"CRC", "CRC", "runts", "giants", "output_errors"}, []string{"crc", "runts", "giants", "output_errors"}},
		{"unknown", "counters.error_growth", []string{"--collect"}, nil},
		{"missing", "counters.error_growth", nil, nil},
		{"unrelated", "stp.down_port", []string{"CRC"}, nil},
		{"history", "counters.error_history", []string{"CRC"}, nil},
		{"power", "optics.rx_power", nil, []string{"rx"}},
		{"device", "health.cpu", nil, []string{"cpu"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := assess.Finding{Rule: tc.rule, Detail: "CRC +30"}
			for _, counter := range tc.counters {
				f.Fields = append(f.Fields, evidence.Field{Key: "counter", Value: counter})
			}
			if got := MetricsForFinding(f); !slices.Equal(got, tc.want) {
				t.Fatalf("metrics %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCounterEvidenceRequiresObservedZero(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0).UTC()
	for _, tc := range []struct {
		name        string
		current     swtele.Opt[uint64]
		findingTime time.Time
		wantDelta   string
		wantGap     string
		wantRefs    int
	}{
		{"stable", swtele.Some[uint64](9), at, "0", "", 1},
		{"growth", swtele.Some[uint64](13), at, "4", "", 0},
		{"missing", swtele.Opt[uint64]{}, at, "", "counter_missing", 0},
		{"reset", swtele.Some[uint64](0), at, "", "counter_reset", 0},
		{"older", swtele.Some[uint64](9), at.Add(-time.Minute), "0", "", 0},
		{"unknown_time", swtele.Some[uint64](9), time.Time{}, "0", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := sample(at, 0)
			s.Previous = sample(at.Add(-time.Minute), 0).Device
			s.Previous.Interfaces.Get(s.Port).Counters.Out.Discards = swtele.Some[uint64](9)
			s.Device.Interfaces.Get(s.Port).Counters.Out.Discards = tc.current
			f := issue("192.0.2.1", "GigabitEthernet1/0/1", priority.P1, "capacity.utilization")
			f.Key, f.ObservedAt = "incident", tc.findingTime
			r := Analyze(Request{Symptom: "slow"}, []Sample{s}, []Issue{f})
			if len(r.Hypotheses) != 1 {
				t.Fatal(r.Hypotheses)
			}
			h := r.Hypotheses[0]
			if h.Code != "queue_pressure" || h.SupportRef.IssueKey != f.Key || h.SupportRef.Rule != f.Finding.Rule ||
				len(h.CounterRefs) != tc.wantRefs {
				t.Fatalf("incorrect evidence: %+v", h)
			}
			checked := false
			for _, c := range r.Checks {
				if c.Code == "" || c.State == Unknown && c.Gap == "" {
					t.Fatalf("missing code: %+v", c)
				}
				if c.Code != "discards" {
					continue
				}
				checked = true
				if c.DeltaText != tc.wantDelta || c.Gap != tc.wantGap {
					t.Fatalf("wrong counter: %+v", c)
				}
				for _, ref := range h.CounterRefs {
					if ref.CheckCode != c.Code || ref.Port != c.Subject.Port || !ref.ObservedAt.Equal(c.At) {
						t.Fatalf("wrong reference: %+v", ref)
					}
				}
			}
			if !checked {
				t.Fatal("no discard observation")
			}
		})
	}
}

func TestSupportFromDirectCheck(t *testing.T) {
	t.Parallel()
	s := sample(time.Unix(1000, 0).UTC(), 0)
	s.Device.Interfaces.Get(s.Port).Oper = swtele.StateDown
	r := Analyze(Request{Symptom: "offline"}, []Sample{s}, nil)
	if len(r.Hypotheses) != 1 || r.Hypotheses[0].Code != "link_interruption" {
		t.Fatal(r.Hypotheses)
	}
	ref := r.Hypotheses[0].SupportRef
	if ref.CheckCode != "link_state" || ref.Dimension != swtele.DimInterfaces || ref.Port != s.Port || ref.ObservedAt.IsZero() || ref.IssueKey != "" {
		t.Fatalf("cannot resolve reference: %+v", ref)
	}
}

func TestDiagnosticClearBreaksCounterContinuity(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0).UTC()
	s := sample(at, 42)
	s.Previous = sample(at.Add(-time.Minute), 10).Device
	current := &s.Device.Interfaces.Get(s.Port).Counters
	current.SinceClear = swtele.Some(20 * time.Second)
	current.Out.Discards = swtele.Some[uint64](10)
	s.Previous.Interfaces.Get(s.Port).Counters.Out.Discards = swtele.Some[uint64](10)
	f := issue("192.0.2.1", s.Port, priority.P1, "capacity.utilization")
	f.Key, f.ObservedAt = "incident", at
	r := Analyze(Request{Symptom: "slow"}, []Sample{s}, []Issue{f})
	if len(r.Hypotheses) != 1 || len(r.Hypotheses[0].CounterRefs) != 0 {
		t.Fatal("unchanged counter after an explicit clear is not an observed zero delta")
	}
	want := map[string]string{"crc": "counter_reset", "discards": "counter_reset", "errors": "counter_missing"}
	for _, c := range r.Checks {
		if c.Dimension != swtele.DimCounters {
			continue
		}
		if c.State != Unknown || c.DeltaText != "" || c.Gap != want[c.Code] {
			t.Fatalf("invalid continuity: %+v", c)
		}
		delete(want, c.Code)
	}
	if len(want) > 0 {
		t.Fatalf("missing counter observations: %v", want)
	}
}
