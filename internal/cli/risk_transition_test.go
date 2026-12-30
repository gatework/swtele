package cli

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestRiskResolutionNeedsIndependentEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, reason string }{
		{"same sample", "not_newer"},
		{"missing time", "missing_time"},
		{"replacement", "identity_changed"},
		{"reused", "reused_sample"},
		{"policy", "policy_changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newRiskLedger(t)
			at := time.Unix(1800000000, 0)
			var before string
			for i := range 2 {
				d := cpuSwitch(at.Add(time.Duration(i)*time.Minute), "192.0.2.1", "sw", 95)
				d.Observe(swtele.DimVersion, evidence.StatusComplete)
				d.Collect(swtele.DimVersion, d.Observed)
				d.System.Serial = "first"
				m := ledger.Manifest{At: d.Observed, Previous: before, AssessPolicy: json.RawMessage("{}")}
				if i == 1 {
					d.System.CPU[0].Now = swtele.Some(10.0)
					switch tc.name {
					case "same sample":
						d.Collected[swtele.DimCPU] = at.UTC()
					case "missing time":
						delete(d.Collected, swtele.DimCPU)
					case "replacement":
						d.System.Serial = "second"
					case "reused":
						d.Acquisition = map[evidence.Dimension]cache.DimensionReceipt{swtele.DimCPU: {Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceReused, ObservedAt: d.Observed}}
					case "policy":
						d.System.CPU[0].Now = swtele.Some(95.0)
						m.AssessPolicy = json.RawMessage(`{"rules":{"health.cpu":{"params":{"percent":99}}}}`)
					}
				}
				published, err := l.store.Publish(t.Context(), before, m, []*swtele.Device{d}, nil)
				if err != nil {
					t.Fatal(err)
				}
				before = published.Batch
			}
			var stdout, stderr bytes.Buffer
			code := Run(t.Context(), []string{"risk", "--resolved", "--rule", "health.cpu", "--json"}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
			var doc struct {
				Result    []assess.Finding
				Freshness queryFreshness
			}
			if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || code != ExitError || len(doc.Result) != 0 || len(doc.Freshness.Gaps) != 1 || doc.Freshness.Gaps[0].Reason != tc.reason {
				t.Fatalf("exit %d err %v got %s %s", code, err, &stdout, &stderr)
			}
		})
	}
}

func TestRiskResolutionOmitsOldRemediation(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(1800000000, 0)
	var ids []string
	for n := range 2 {
		d := counterSwitch(at.Add(time.Duration(n)*time.Minute), 0)
		for _, dim := range []evidence.Dimension{swtele.DimStack, swtele.DimMAD} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
		d.Stack = &swtele.Stack{Kind: swtele.StackIRF, Members: []swtele.Member{{ID: 1}, {ID: 2}}, MAD: &swtele.MAD{}}
		if n == 1 {
			d.Stack.MAD.Modes = []string{"bfd"}
		}
		ids = append(ids, l.save(t, d))
	}
	var fs []assess.Finding
	l.run(t, ExitOK, &fs, "risk", "--resolved", "--rule", "stack.mad_disabled")
	if len(fs) != 1 || fs[0].Remediation != nil || len(fs[0].Verify) == 0 || findingField(fs[0], "change") != "resolved" || findingField(fs[0], "previous_batch") != ids[0] || findingField(fs[0], "batch") != ids[1] ||
		findingField(fs[0], "observed_at") != at.Add(time.Minute).UTC().Format(time.RFC3339Nano) {
		t.Fatalf("unverified resolution %+v", fs)
	}
}

func TestRiskExplicitGrowthNeedsPreviousSample(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(1800000000, 0)
	for n := range 2 {
		d := counterSwitch(at.Add(time.Duration(n)*time.Minute), 0)
		d.Collected[swtele.DimCounters] = at
		l.save(t, d)
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), []string{"risk", "--rule", "counters.error_growth", "--json"}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
		var doc struct {
			Result    []assess.Finding
			Freshness queryFreshness
			Status    string
		}
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || code != ExitError || doc.Status != "partial" || len(doc.Result) != 0 || doc.Freshness.ComparisonState != "previous_sample_required" {
			t.Fatalf("round %d exit %d err %v got %s %s", n, code, err, &stdout, &stderr)
		}
	}
}

func TestRiskFlapResolutionNeedsSameRole(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"uncollected", "missing_neighbor", "stale", "recovered"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			l := newRiskLedger(t)
			at := time.Unix(1800000000, 0)
			var first string
			for n := range 2 {
				d := counterSwitch(at.Add(time.Duration(n)*25*time.Hour), 0)
				d.Observe(swtele.DimFlap, evidence.StatusComplete)
				d.Collect(swtele.DimFlap, d.Observed)
				d.Interfaces.Get("GE1/0/1").Flap.Since = swtele.Some(time.Minute + time.Duration(n)*25*time.Hour)
				if n == 0 || state != "uncollected" {
					d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
					d.Collect(swtele.DimNeighbors, d.Observed)
					if state == "stale" {
						d.Collected[swtele.DimNeighbors] = at
					}
					if n == 0 || state != "missing_neighbor" {
						d.Neighbors = []swtele.Neighbor{{LocalPort: "GE1/0/1", System: "upstream", Port: "GE2/0/2", Protocol: "lldp", Capabilities: []string{"bridge"}}}
					}
				}
				batch := l.save(t, d)
				if n == 0 {
					first = batch
				}
			}
			var fs []assess.Finding
			l.run(t, ExitOK, &fs, "risk", "--batch", first, "--rule", "flap.recent")
			if len(fs) != 1 || findingField(fs[0], "criterion") != "infra" {
				t.Fatalf("initial flap not detected: %+v", fs)
			}
			code, want := ExitError, 0
			if state == "recovered" {
				code, want = ExitOK, 1
			}
			l.run(t, code, &fs, "risk", "--resolved", "--rule", "flap.recent")
			if len(fs) != want {
				t.Fatalf("flap comparison: %+v", fs)
			}
		})
	}
}
