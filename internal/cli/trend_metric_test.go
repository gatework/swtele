package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

func TestTrendAddedMetricsThroughLedger(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Add(-3 * time.Minute)
	for n := range 3 {
		d := counterSwitch(at.Add(time.Duration(n)*time.Minute), 0)
		d.Observe(swtele.DimRates, evidence.StatusComplete)
		d.Collect(swtele.DimRates, d.Observed)
		p := d.Interfaces.Get("GE1/0/1")
		p.Counters.Out.Errors = swtele.Some(uint64(1<<54 + n))
		p.Counters.In.Discards = swtele.Some(uint64(n))
		p.Counters.Giants = swtele.Some(uint64(n + 1))
		p.Counters.Runts = swtele.Some(uint64(n + 2))
		p.Rates = swtele.Rates{Window: time.Minute, InBps: swtele.Some(float64(n)), OutBps: swtele.Some(2.5 + float64(n))}
		if n == 2 {
			p.Rates.Window = 5 * time.Minute
		}
		l.save(t, d)
	}
	for _, m := range []metrics.Metric{metrics.OutputErrors, metrics.InDiscards, metrics.Giants, metrics.Runts, metrics.InBPS, metrics.OutBPS} {
		args := []string{"trend", "--metric", string(m), "--port", "GE1/0/1"}
		var rows []trendSeries
		l.run(t, 0, &rows, args...)
		if len(rows) != 1 || len(rows[0].Points) != 3 {
			t.Fatal(m, rows)
		}
		last := rows[0].Points[2]
		if m.Counter() {
			if last.Comparison != "comparable" || last.Delta.Or(0) != 1 || last.PerHour.Or(0) != 60 {
				t.Fatal(m, last)
			}
		} else {
			if last.Comparison != "gap" || last.WindowSeconds != 300 || last.Delta.OK {
				t.Fatal(m, last)
			}
			if text := diagnosticCLI(t, l.home, 0, args...); !strings.Contains(text, "窗口") || !strings.Contains(text, "300") {
				t.Fatal(text)
			}
		}
	}
}

func TestTrendGaugeRankDoesNotCrossWindowGap(t *testing.T) {
	t.Parallel()
	rows := []metrics.Series{
		{Device: "mixed", Metric: metrics.InBPS, Points: []metrics.Point{{Value: "1", WindowSeconds: 60}, {Value: "1000", WindowSeconds: 300, AfterGap: true}}},
		{Device: "observed", Metric: metrics.InBPS, Points: []metrics.Point{{Value: "1", WindowSeconds: 60}, {Value: "2", WindowSeconds: 60}}},
	}
	table := summaryTable(rows, metrics.InBPS)
	if table.Rows[0][0] != "observed" || table.Rows[0][4] != "+1" || table.Rows[1][4] != "-" {
		t.Fatal(table.Rows)
	}
}
