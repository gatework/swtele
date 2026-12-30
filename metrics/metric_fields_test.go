package metrics_test

import (
	"encoding/json"
	"math"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

func newMetricSample(n int, window time.Duration) metrics.Snapshot {
	at := time.Date(2026, 1, 1, n, 0, 0, 0, time.UTC)
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.10")}, at)
	for _, dim := range []evidence.Dimension{swtele.DimCounters, swtele.DimRates} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	i := d.Interfaces.Ensure("GE1/0/1")
	i.Kind, i.Oper, i.Speed = swtele.KindPhysical, swtele.StateUp, swtele.Some[uint64](10000)
	i.Counters.Out.Errors = swtele.Some(uint64(n))
	i.Counters.In.Discards = swtele.Some(uint64(1<<54 + n))
	i.Counters.Giants = swtele.Some(uint64(2 + n))
	i.Counters.Runts = swtele.Some(uint64(10 + n))
	i.Rates = swtele.Rates{Window: window, InBps: swtele.Some(float64(n)), OutBps: swtele.Some(2.5 + float64(n))}
	return metrics.From(strconv.Itoa(n), at, []*swtele.Device{d})
}

func TestAdditionalMetricsAndRateWindows(t *testing.T) {
	t.Parallel()
	samples := []metrics.Snapshot{newMetricSample(0, time.Minute), newMetricSample(1, time.Minute), newMetricSample(2, time.Minute), newMetricSample(3, 5*time.Minute), newMetricSample(4, 0)}
	b, err := json.Marshal(samples)
	if err != nil {
		t.Fatal(err)
	}
	var restored []metrics.Snapshot
	if err := json.Unmarshal(b, &restored); err != nil {
		t.Fatal(err)
	}
	for m, first := range map[metrics.Metric]string{metrics.OutputErrors: "0", metrics.InDiscards: "18014398509481984", metrics.Giants: "2", metrics.Runts: "10", metrics.InBPS: "0", metrics.OutBPS: "2.5", metrics.Util: "0.025"} {
		trend := metrics.Trend(restored, m, nil, nil)
		if len(trend) != 1 || len(trend[0].Points) != 5 || trend[0].Points[0].Value.String() != first || !metrics.Trend(restored[:3], m, nil, nil)[0].Sustained() {
			t.Fatalf("invalid %s: %+v", m, trend)
		}
		points := trend[0].Points
		if m.Counter() {
			if trend[0].Growth() != 4 || points[0].Delta.OK || points[2].Delta.Or(0) != 1 || points[1].PerHour.Or(0) != 1 || points[3].AfterGap || points[2].WindowSeconds != 0 {
				t.Fatalf("counter %s: %+v", m, points)
			}
		} else if points[0].WindowSeconds != 60 || points[2].AfterGap || !points[3].AfterGap || !points[4].AfterGap || trend[0].Sustained() || points[1].Delta.OK {
			t.Fatalf("window %s: %+v", m, points)
		}
	}
}

func TestLegacyAndIncompleteMetricFields(t *testing.T) {
	t.Parallel()
	samples := []metrics.Snapshot{newMetricSample(0, time.Minute), newMetricSample(1, time.Minute), newMetricSample(2, time.Minute)}
	d := samples[1].Devices["192.0.2.10"]
	var old metrics.Port
	if err := json.Unmarshal([]byte(`{"crc":1,"in_errors":2,"out_discards":3,"util_percent":10}`), &old); err != nil {
		t.Fatal(err)
	}
	d.Ports["GE1/0/1"] = old
	for _, m := range []metrics.Metric{metrics.OutputErrors, metrics.InDiscards, metrics.Giants, metrics.Runts, metrics.InBPS, metrics.OutBPS} {
		series := metrics.Trend(samples, m, nil, nil)
		if len(series) != 1 || len(series[0].Points) != 2 || !series[0].Points[1].AfterGap || series[0].Points[1].Delta.OK || series[0].Sustained() {
			t.Fatalf("legacy %s incorrectly counted: %+v", m, series)
		}
	}
	if row := metrics.Trend(samples, metrics.Util, nil, nil)[0]; !row.Points[1].AfterGap || !row.Points[2].AfterGap || row.Sustained() {
		t.Fatal(row)
	}
	for _, v := range []float64{-1, math.NaN(), math.Inf(1)} {
		d.Ports["GE1/0/1"] = metrics.Port{InBPS: swtele.Some(v), Window: time.Minute}
		if series := metrics.Trend(samples, metrics.InBPS, nil, nil); len(series) != 1 || len(series[0].Points) != 2 || !series[0].Points[1].AfterGap {
			t.Fatalf("invalid rate survived: %+v", series)
		}
	}
}
