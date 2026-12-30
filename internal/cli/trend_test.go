package cli

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

func TestTrendComparisonWire(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0).UTC()
	series := metrics.Series{Metric: metrics.CRC, Points: []metrics.Point{
		{Batch: "a", At: at, Value: "3"},
		{Batch: "b", At: at.Add(time.Minute), Value: "3", Delta: swtele.Some(uint64(0))},
		{Batch: "c", At: at.Add(2 * time.Minute), Value: "0", Reset: true},
		{Batch: "d", At: at.Add(4 * time.Minute), Value: "5", AfterGap: true},
		{Batch: "e", At: at.Add(5 * time.Minute), Value: "7"},
	}}
	out := describeTrend(series)
	for i, want := range []string{"baseline", "comparable", "reset", "gap", "incomplete"} {
		if p := out.Points[i]; p.Comparison != want || (p.Elapsed > 0) != (i == 1) || (i > 0 && p.Previous != series.Points[i-1].Batch) {
			t.Errorf("%d: got %+v, want %s", i, p, want)
		}
	}
	data, err := json.Marshal(out)
	var legacy metrics.Series
	if err != nil || json.Unmarshal(data, &legacy) != nil || len(legacy.Points) != 5 || !legacy.Points[1].Delta.OK || !legacy.Points[2].Reset {
		t.Fatalf("lost original samples: %s %v", data, err)
	}
}
