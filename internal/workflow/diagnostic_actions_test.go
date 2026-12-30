package workflow

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/swtele/diagnosis"
)

func TestDiagnosticVerificationByRule(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, port string
		rule       assess.RuleID
		metrics    []string
		operations []string
	}{
		{"down", "GE1/0/1", "link.down", nil, []string{"port", "dependencies", "impact"}},
		{"stp", "GE1/0/1", "stp.down_port", nil, []string{"port", "dependencies", "impact"}},
		{"aggregate", "Po1", "lag.member_unselected", nil, []string{"port", "redundancy", "impact"}},
		{"stack", "", "stack.member_lost", nil, []string{"device", "redundancy", "impact"}},
		{"routing", "", "routing.peer_down", nil, []string{"device", "topology.peers"}},
		{"cpu", "", "health.cpu", []string{"cpu"}, []string{"device", "trend", "measurement"}},
		{"optics", "GE1/0/2", "optics.rx_power", []string{"rx"}, []string{"port", "trend", "measurement"}},
		{"giants", "GE1/0/2", "counters.error_growth", []string{"giants"}, []string{"port", "trend", "measurement", "dependencies"}},
		{"no_counter_name", "GE1/0/2", "counters.error_growth", nil, []string{"port", "dependencies"}},
		{"missing_port", "", "counters.error_growth", []string{"giants"}, []string{"device"}},
		{"unknown_metric", "GE1/0/2", "counters.error_growth", []string{"--collect"}, []string{"port", "dependencies"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ref := diagnosis.EvidenceRef{Rule: tc.rule, Mgmt: "192.0.2.12", Port: tc.port, Metrics: tc.metrics}
			report := diagnosis.Report{Hypotheses: []diagnosis.Hypothesis{{SupportRef: ref}}}
			steps := DiagnosticSteps(diagnosis.Request{Device: true, Symptom: "slow"}, "core", "now", "before", nil, report, false)
			var ops []string
			for _, step := range steps {
				ops = append(ops, step.Operation)
				args := step.Action(nil).Arguments
				if step.Target != ref.Mgmt || args["batch"] != "now" || !slices.Equal(step.Hypotheses, []int{0}) {
					t.Fatalf("wrong scope: %+v", step)
				}
				if step.Operation == "measurement" || step.Operation == "trend" {
					if !slices.Contains(tc.metrics, step.Metric) {
						t.Fatalf("unrelated metric: %+v", step)
					}
					if tc.port == "" && args["port"] != nil {
						t.Errorf("empty port in device read: %v", args)
					}
				}
				if tc.rule == "counters.error_growth" && step.Operation == "measurement" {
					if args["compare"] != "before" {
						t.Errorf("lost counter baseline: %v", args)
					}
				} else if args["compare"] != nil {
					t.Errorf("unrelated comparison: %v", args)
				}
			}
			if !slices.Equal(ops, tc.operations) {
				t.Fatalf("operations %v, want %v", ops, tc.operations)
			}
		})
	}
}

func TestDiagnosticStepsSeparateSubjects(t *testing.T) {
	t.Parallel()
	report := diagnosis.Report{Hypotheses: []diagnosis.Hypothesis{
		{SupportRef: diagnosis.EvidenceRef{Mgmt: "192.0.2.1", Port: "GE1/0/1", Rule: "link.down"}},
		{SupportRef: diagnosis.EvidenceRef{Mgmt: "192.0.2.2", Port: "GE1/0/8", Rule: "counters.error_growth", Metrics: []string{"errors"}}},
		{SupportRef: diagnosis.EvidenceRef{Mgmt: "192.0.2.1", Port: "GE1/0/1", Rule: "link.mtu_mismatch"}},
	}}
	req := diagnosis.Request{Device: true}
	steps := DiagnosticSteps(req, "core", "now", "before", nil, report, false)
	if len(steps) != 7 || !slices.Equal(steps[0].Hypotheses, []int{0, 2}) || !slices.Equal(steps[1].Hypotheses, []int{0, 2}) {
		t.Fatalf("expected shared port and dependency reads: %+v", steps)
	}
	for _, step := range steps {
		for _, i := range step.Hypotheses {
			ref := report.Hypotheses[i].SupportRef
			if step.Target != ref.Mgmt || step.Port != ref.Port {
				t.Fatalf("wrong subject: %+v for %+v", step, ref)
			}
		}
	}
	filtered := DiagnosticSteps(req, "core", "now", "before", nil, report, true)
	for _, step := range filtered {
		if step.Operation != "port" && step.Operation != "trend" {
			t.Fatalf("selector dropped during drill-down: %+v", step)
		}
	}
}

func TestDiagnosticStepsPreserveLocationBatches(t *testing.T) {
	t.Parallel()
	req := diagnosis.Request{To: "192.0.2.2"}
	steps := DiagnosticSteps(req, "192.0.2.1", "now", "", []DiagnosticEnd{{Batch: "before"}, {Batch: "now"}}, diagnosis.Report{}, false)
	if len(steps) != 2 || steps[0].Operation != "locate" || steps[1].Operation != "locate" ||
		steps[0].Batch != "before" || steps[1].Batch != "now" || steps[0].To != "" || steps[1].Target != req.To {
		t.Fatal(steps)
	}
}
