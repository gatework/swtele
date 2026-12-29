package cli

import (
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

func TestBatchTrendUsesSampleIdentity(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var batches []string
	for i, sample := range []struct {
		hour           int
		id, name, site string
		crc            uint64
	}{
		{0, "retired", "edge", "west", 500},
		{1, "current", "edge", "west", 0},
		{1, "current", "old", "east", 0}, // Same sample, replayed with another name.
		{3, "current", "edge", "west", 12},
		{2, "current", "old", "west", 10}, // Late import.
		{4, "current", "edge", "east", 15},
		{4, "current", "edge", "west", 15}, // Replay must not reinstate the excluded observation.
		{5, "current", "edge", "west", 18},
	} {
		d := counterSwitch(start.Add(time.Duration(i)*time.Hour), sample.crc)
		d.Collected[swtele.DimCounters] = start.Add(time.Duration(sample.hour) * time.Hour)
		d.Identity.ID, d.Identity.Name, d.Identity.Site = sample.id, sample.name, sample.site
		batches = append(batches, l.save(t, d))
	}
	var rows []metrics.Series
	args := []string{"trend", "edge", "--select", "site=west", "--batch", batches[7], "--batches", "8", "--port", "GE1/0/1"}
	l.run(t, 0, &rows, args...)
	if len(rows) != 3 {
		t.Fatalf("wanted three runs, got %+v", rows)
	}
	for i, batch := range []string{batches[1], batches[3], batches[7]} {
		s := rows[i]
		if s.DeviceID != "current" || len(s.Points) != 1 || s.Points[0].Batch != batch || s.Points[0].Delta.OK || s.Points[0].Reset {
			t.Errorf("run %d: %+v", i, s)
		}
	}
	l.run(t, 0, &rows, append(args, "--sustained")...)
	if len(rows) != 0 {
		t.Fatalf("sustained trend bridged excluded samples: %+v", rows)
	}
}
