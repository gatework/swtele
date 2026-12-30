package cli

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func TestTrendUsesReceiptScopeBeforeAndAfterBackfill(t *testing.T) {
	t.Parallel()
	for _, status := range []evidence.Status{evidence.StatusPartial, evidence.StatusFailed} {
		t.Run(status.String(), func(t *testing.T) {
			t.Parallel()
			checkTrendReceiptScope(t, status)
		})
	}
}

func checkTrendReceiptScope(t *testing.T, interruption evidence.Status) {
	t.Helper()
	l := newRiskLedger(t)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	var batch string
	for hour, value := range []uint64{10, 999, 13, 700, 20, 24} {
		d := counterSwitch(day.Add(time.Duration(hour)*time.Hour), value)
		r := workflow.StoredReceipt(d, cache.SourceCollected, []evidence.Dimension{swtele.DimCounters})
		switch hour {
		case 1:
			// Refreshing interfaces alone does not advance the counter clock.
			r = workflow.StoredReceipt(d, cache.SourceCollected, []evidence.Dimension{swtele.DimInterfaces})
		case 2:
			r = workflow.StoredReceipt(d, cache.SourceReused, []evidence.Dimension{swtele.DimCounters})
		case 3:
			// A failed command may have no output at all, even on a device
			// that returned other measurements and retains older counters.
			if interruption == evidence.StatusFailed {
				r = workflow.StoredReceipt(d, cache.SourceCollected, []evidence.Dimension{swtele.DimInterfaces})
				failed := cache.SummarizeCommands(swtele.DimCounters, []cache.CommandReceipt{{
					Command: "show counters", Source: cache.SourceUnavailable, Failure: failure.CodeTimeout,
				}})
				r.Dimensions = append(r.Dimensions, failed)
			} else {
				r.Dimensions[0].Status = evidence.StatusPartial
			}
		}
		m, err := l.store.Publish(t.Context(), batch, ledger.Manifest{At: d.Observed, Receipts: []cache.Receipt{r}}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		batch = m.Batch
	}
	base := []string{"trend", "--port", "GE1/0/1", "--metric", "crc", "--offline"}
	check := func(stage string, args ...string) {
		t.Helper()
		var got []metrics.Series
		l.run(t, 0, &got, append(base, args...)...)
		if len(got) != 1 {
			t.Fatalf("%s: got %d series", stage, len(got))
		}
		pts := got[0].Points
		if len(pts) != 4 || pts[1].AfterGap || pts[1].Delta.Or(0) != 3 || !pts[2].AfterGap || pts[2].Delta.OK || pts[3].Delta.Or(0) != 4 || got[0].Growth() != 7 {
			t.Errorf("%s: %d samples, growth %v, want 4 samples and growth 7 across one interruption", stage, len(pts), got[0].Growth())
		}
	}
	check("batches", "--batch", batch, "--batches", "6")
	window := []string{"--from", day.Format(time.RFC3339), "--to", day.AddDate(0, 0, 1).Format(time.RFC3339)}
	for _, stage := range []string{"pending", "archived", "replayed"} {
		if stage != "pending" {
			l.run(t, 0, &history.BackfillResult{}, "ledger", "backfill")
		}
		check(stage, window...)
		var daily []history.DailyMetric
		l.run(t, 0, &daily, append(append(base, window...), "--resolution", "day")...)
		if len(daily) != 1 || daily[0].Count != 4 || !daily[0].Interrupted || daily[0].Growth != "" || daily[0].Max.String() != "24" {
			t.Errorf("%s: daily data includes an unobserved value or growth across a gap: %+v", stage, daily)
		}
	}
}
