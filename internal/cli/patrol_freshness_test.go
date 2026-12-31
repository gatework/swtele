package cli

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
)

func TestPatrolFreshnessByEvidence(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name   string
		dim    evidence.Dimension
		cpu    float64
		window time.Duration
	}{
		{"healthy cpu", swtele.DimCPU, 10, 30 * time.Minute},
		{"high cpu", swtele.DimCPU, 99, 30 * time.Minute},
		{"runtime", swtele.DimEnvironment, 0, 2 * time.Hour},
		{"configuration", swtele.DimConfig, 0, 48 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newRiskLedger(t)
			q := patrol.Query{Review: true, Layout: nboot.Env{App: "swtele", Home: l.home, Environ: map[string]string{}}}
			for i := range 2 {
				at := now.Add(time.Duration(i-1) * time.Minute)
				d := cpuSwitch(at, "192.0.2.1", "edge", tc.cpu)
				if tc.dim != swtele.DimCPU {
					d.Coverage = evidence.Coverage{}
					d.System.CPU = nil
				}
				d.Observe(tc.dim, evidence.StatusComplete)
				d.Collect(tc.dim, at)
				if tc.dim == swtele.DimConfig {
					d.Config = &swtele.DeviceConfig{At: at, TimeBasis: "observed", Source: ledger.ConfigSourceSnapshot}
				}
				m := ledger.Manifest{At: at, Previous: q.After, AssessPolicy: json.RawMessage("{}")}
				v, err := l.store.Publish(t.Context(), q.After, m, []*swtele.Device{d}, nil)
				if err != nil {
					t.Fatal(err)
				}
				q.Before, q.After = q.After, v.Batch
			}
			var fill history.BackfillResult
			l.run(t, 0, &fill, "ledger", "backfill")
			q.Now = now.Add(tc.window)
			r, err := Patrol(t.Context(), q)
			if err != nil || !r.Comparable || slices.Contains(r.Gaps, "stale_evidence") || r.Coverage["passed"]+r.Coverage["findings"] == 0 {
				t.Fatalf("at window: %+v err=%v", r, err)
			}
			q.Now = q.Now.Add(time.Minute)
			r, err = Patrol(t.Context(), q)
			if err != nil || r.Comparable || !slices.Contains(r.Gaps, "stale_evidence") || r.Coverage["passed"]+r.Coverage["findings"] != 0 {
				t.Fatalf("after window: %+v err=%v", r, err)
			}
			if tc.cpu == 99 && (len(r.Items) != 1 || r.Items[0].Change != "incomparable" || r.Items[0].Impact != 0 ||
				r.Items[0].Confirmation != "needs_verification" || !slices.Contains(r.Items[0].Gaps, "stale_evidence")) {
				t.Fatal("stale CPU missing", r.Items)
			}
		})
	}
}

func TestPatrolSingleReceipt(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	env, r := situationInstallation(t)
	now := time.Now().UTC().Truncate(time.Second)
	ids := publishSituationRounds(t, env, r, now)
	if result, err := r.BackfillHistory(ctx); err != nil || result.Indexed != len(ids) {
		t.Fatalf("backfill %+v %v", result, err)
	}
	selection, err := r.Situation(ctx, "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	q := selection.Selection.Query
	before := q.BeforeRound
	q.Before, q.BeforeRound, q.Scheduled, q.Review = "", patrol.Round{}, false, true
	if got, err := Patrol(ctx, q); err != nil || got.Checked != 2 || got.Comparable || got.After != ids[2] {
		t.Fatalf("matched single receipt: %+v err=%v", got, err)
	}
	q.AfterRound.Collection = before.Collection
	if got, err := Patrol(ctx, q); err != nil || got.Checked != 0 || len(got.Items) != 0 || !slices.Contains(got.Gaps, "ledger_receipt_mismatch") {
		t.Fatalf("mismatched single receipt: %+v err=%v", got, err)
	}
}

// An omitted routing protocol cannot make a valid scope stale. If both
// were collected, a later sample from one cannot refresh the other.
func TestPatrolRoutingClock(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	d := cpuSwitch(now, "192.0.2.1", "edge", 5)
	d.Observe(swtele.DimBGP, evidence.StatusComplete)
	d.Collect(swtele.DimBGP, now)
	coverage := check.Coverage(d.Coverage)
	checkAge := func(c evidence.Coverage) string {
		return ruleClock(patrol.Query{Now: now}, d, c, []evidence.Dimension{check.DimRoutingPeers}, 2*time.Hour)
	}
	if got := checkAge(coverage); got != "" {
		t.Fatal(got)
	}
	coverage = coverage.With(swtele.DimOSPF, evidence.StatusComplete)
	if got := checkAge(coverage); got != "missing_proof" {
		t.Fatal(got)
	}
	d.Collect(swtele.DimOSPF, now.Add(-3*time.Hour))
	if got := checkAge(coverage); got != "stale_evidence" {
		t.Fatal(got)
	}
	d.Collected[swtele.DimBGP] = now.Add(time.Second)
	if got := checkAge(coverage); got != "future_evidence" {
		t.Fatal(got)
	}
}
