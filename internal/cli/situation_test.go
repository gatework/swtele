package cli

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestSituationLinkTransition(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	now := time.Now().UTC().Truncate(time.Second)
	var prev string
	var ids []string
	for j := range 4 {
		at := now.Add(time.Duration(j-4) * time.Minute)
		d := counterSwitch(at, 0)
		d.Identity.Role = "core"
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
		d.Collect(swtele.DimNeighbors, at)
		p := d.Interfaces.Get("GE1/0/1")
		p.Admin = swtele.StateUp
		if j == 1 || j == 2 {
			p.Oper = swtele.StateDown
		}
		m, err := l.store.Publish(t.Context(), prev, ledger.Manifest{At: at, Previous: prev, AssessPolicy: json.RawMessage("{}")}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		prev = m.Batch
		ids = append(ids, prev)
	}
	var fill history.BackfillResult
	l.run(t, 0, &fill, "ledger", "backfill")
	for _, tc := range []struct {
		from, to int
		want     string
	}{{0, 1, "new"}, {0, 2, "new"}, {1, 2, "persistent"}, {1, 3, "resolved"}} {
		var doc workflow.SituationReport
		l.run(t, 0, &doc, "situation", "--compare", ids[tc.from], "--batch", ids[tc.to])
		if tc.from == 0 && !slices.Contains(doc.TrendGaps, "missing_baseline") {
			t.Fatalf("missing older counter interval not disclosed: %+v", doc)
		}
		if tc.want == "resolved" {
			if len(doc.Items) != 1 {
				t.Fatal(doc.Items)
			}
			i := doc.Items[0]
			if i.Impact != nil || i.Verification == nil || i.Verification.Basis != "interface_up" || !i.ObservedAt.Equal(now.Add(-time.Minute)) || !i.Verification.PreviousAt.Equal(now.Add(-3*time.Minute)) ||
				len(i.NextActions) != 1 || i.NextActions[0].Operation != "swtele.telemetry.coverage" || i.NextActions[0].Arguments["batch"] != ids[tc.to] || i.NextActions[0].Arguments["device-key"] != i.DeviceKey || i.NextActions[0].Arguments["dimension"] != "interfaces" {
				t.Fatalf("missing read-only recovery proof: %+v", i)
			}
		}
		if !doc.Comparable || !slices.ContainsFunc(doc.Items, func(x workflow.SituationItem) bool { return x.Rule == "link.down" && x.Change == tc.want }) {
			t.Fatalf("%+v: %+v", tc, doc)
		}
	}
}

func TestFleetReadScope(t *testing.T) {
	t.Parallel()
	if !new(app).bootSettings(bootstrap.Settings{Offline: true}).Offline {
		t.Fatal("command offline mode lost")
	}
	l := newRiskLedger(t)
	for _, flag := range []string{"--site-key", "--dimension", "--role", "--device-key"} {
		diagnosticCLI(t, l.home, ExitUsage, "telemetry", "coverage", flag+"=", "--json")
	}
	diagnosticCLI(t, l.home, ExitUsage, "situation", "--site-key=", "--json")
}

func TestSituationCounterBaselineScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                                           string
		first, missingCurrent, counterFinding, warning bool
	}{
		{"initial observation", true, false, false, true},
		{"unavailable earlier interval", false, false, false, false},
		{"unavailable current interval", true, true, false, false},
		{"affected finding", true, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := patrol.Report{Comparable: true, Coverage: map[string]int{}, Gaps: []string{"missing_baseline", "incomplete_assessment"}}
			if tc.missingCurrent {
				p.Coverage["missing_baseline"] = 1
			}
			if tc.counterFinding {
				p.Items = []patrol.Item{{Rule: "counters.error_growth"}}
			}
			gaps, trend := situationGaps(p, tc.first)
			if slices.Contains(trend, "missing_baseline") != tc.warning || slices.Contains(gaps, "missing_baseline") == tc.warning || !slices.Contains(gaps, "incomplete_assessment") || len(p.Gaps) != 2 {
				t.Fatal(gaps, trend)
			}
		})
	}
}
