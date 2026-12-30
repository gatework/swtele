package cli

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
)

func TestTriagePartialSelectionLimitsCollection(t *testing.T) {
	t.Parallel()
	args := []string{"risk", "--triage", "edge", "--collect", "--dry-run"}
	for _, tc := range []struct {
		name    string
		flags   []string
		want    evidence.Dimension
		invalid bool
	}{
		{"port", []string{"--port", "GE1/0/1"}, swtele.DimInterfaces, false},
		{"capacity", []string{"--category", "capacity"}, swtele.DimRates, false},
		{"no-device-cpu-for-port", []string{"--rule", "health.cpu", "--port", "GE1/0/1"}, "", true},
		{"excluded-lifecycle", []string{"--rule", "lifecycle.", "--exclude-rule", "lifecycle."}, "", true},
		{"contradiction", []string{"--category", "capacity", "--rule", "lifecycle."}, "", true},
		{"version", []string{"--category", "compliance"}, swtele.DimVersion, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newRiskLedger(t)
			diagnosticInventory(t, l)
			argv := append(slices.Clone(args), tc.flags...)
			if tc.invalid {
				assuranceFailure(t, l, argv...)
				return
			}
			var plan bootstrap.CollectionPlan
			l.run(t, 0, &plan, argv...)
			if !slices.Contains(plan.Dimensions, tc.want) {
				t.Fatalf("missing intended probe: %v", plan.Dimensions)
			}
			for _, dim := range []evidence.Dimension{swtele.DimCPU, swtele.DimMemory, swtele.DimMAD, swtele.DimEnvironment, swtele.DimBGP, swtele.DimOSPF, swtele.DimVersion} {
				if dim != tc.want && slices.Contains(plan.Dimensions, dim) {
					t.Errorf("unrelated %s probe in %v", dim, plan.Dimensions)
				}
			}
		})
	}
}

func TestTriageRejectsReplacementAtSameAddress(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	old := counterSwitch(time.Now().UTC(), 10)
	old.Identity.Platform = "h3c"
	old.Identity.ID = "retired"
	l.save(t, old)
	assuranceFailure(t, l, "risk", "--triage", "192.0.2.1", "--collect", "--dry-run", "--rule", "health.cpu")
}
