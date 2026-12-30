package cli

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/workflow"
)

func TestAtomicTelemetryRotatedPins(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Truncate(time.Second).Add(-3 * time.Minute)
	first := l.save(t, counterSwitch(at, 3))
	d := counterSwitch(at.Add(time.Minute), 17)
	second := l.save(t, d)
	key := swtele.ObservationKey(d.Identity)
	l.save(t, counterSwitch(at.Add(2*time.Minute), 500))
	var backfill history.BackfillResult
	l.run(t, 0, &backfill, "ledger", "backfill")
	if backfill.Indexed != 3 {
		t.Fatalf("backfill: %+v", backfill)
	}
	args := []string{"measurement", "--metric", "crc", "--port", "GE1/0/1", "--device-key", key, "--batch", second, "--compare", first}
	var want workflow.Measurement
	l.run(t, 0, &want, args...)
	if n, err := l.store.Prune(t.Context(), 1); err != nil || n != 2 {
		t.Fatalf("rotate: %d, %v", n, err)
	}
	var got workflow.Measurement
	l.run(t, 0, &got, args...)
	if !reflect.DeepEqual(got, want) || got.Current.Mgmt != "" || got.Previous == nil || got.Previous.Mgmt != "" || got.Delta == nil || *got.Delta != 14 {
		t.Fatalf("archive changed the observation: %+v", got)
	}
	var deps workflow.DependencyReport
	l.run(t, 1, &deps, "dependencies", "--device-key", key, "--batch", second)
	if deps.Batch != second || deps.DeviceKey != key || deps.Mgmt != "" {
		t.Fatalf("wrong network root: %+v", deps)
	}
	var coverage workflow.TelemetryCoverage
	l.run(t, 0, &coverage, "telemetry", "coverage", "--device-key", key, "--dimension", "counters", "--batch", second)
	if coverage.Batch != second || coverage.Targets != 1 || coverage.Gaps != 0 {
		t.Fatalf("coverage: %+v", coverage)
	}
	var summary workflow.TelemetrySummary
	l.run(t, 0, &summary, "telemetry", "summary", "--metric", "crc", "--port", "GE1/0/1", "--batch", second, "--compare", first)
	if summary.Batch != second || summary.Compare != first || len(summary.Items) != 1 || summary.Items[0].Delta == nil || *summary.Items[0].Delta != 14 {
		t.Fatalf("summary: %+v", summary)
	}
	raw := diagnosticCLI(t, l.home, ExitError, "measurement", "--metric", "cpu", "--device-key", key, "--batch", "missing", "--json")
	if !strings.Contains(raw, "batch_unavailable") || !strings.Contains(raw, `"result":null`) {
		t.Fatal(raw)
	}
}
