package sqlite_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/metrics"
)

func TestMissingMetricScopedToPortAcrossPendingAndSealedDays(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, h := metricArchive(t)
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.11")}
	build := func(n int) history.Projection {
		p := counterBatch([]string{"first", "omission", "third", "fourth"}[n], day.Add(time.Duration(n)*time.Hour), id, uint64(n+1))
		d := p.Ledger.Devices()[0]
		i := d.Interfaces.Ensure("GE1/0/2")
		i.Kind, i.Counters.CRC = swtele.KindPhysical, swtele.Some(uint64(n+1))
		if n == 1 {
			d.Interfaces.Ensure("GE1/0/1").Counters.CRC = swtele.Opt[uint64]{}
		}
		p.Snapshot = metrics.From(p.Manifest.Batch, p.Manifest.At, p.Ledger.Devices())
		return p
	}
	for _, n := range []int{3, 0, 2} {
		if err := h.Put(ctx, build(n)); err != nil {
			t.Fatal(err)
		}
	}
	pending := build(1)
	w := sqlite.MetricWindow{Metric: metrics.CRC, From: day, To: day.AddDate(0, 0, 1), Filter: history.MetricFilter{Port: "GigabitEthernet1/0/1"},
		Pending: []string{"omission"}, Load: func(context.Context, string) (history.Projection, error) { return pending, nil }}
	check := func(index *sqlite.History) error {
		if w.Daily {
			rows, err := index.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
			if err != nil || len(rows) != 1 || rows[0].Count != 3 || !rows[0].Interrupted || rows[0].Min.String() != "1" || rows[0].Last.String() != "4" ||
				rows[0].Growth != "" || rows[0].PerHour != nil || rows[0].Intervals != 0 || rows[0].ElapsedSeconds != 0 || rows[0].Resets != 0 {
				t.Fatalf("interrupted day: %+v, %v", rows, err)
			}
		} else {
			rows, err := index.Samples(ctx, w.Metric, w.From, w.To, w.Filter)
			if err != nil || len(rows) != 1 || len(rows[0].Points) != 3 || rows[0].Growth() != 1 || !rows[0].Points[1].AfterGap || rows[0].Sustained() {
				t.Fatalf("interrupted series: %+v, %v", rows, err)
			}
		}
		return nil
	}
	for _, daily := range []bool{false, true} {
		w.Daily = daily
		if err := sqlite.ReadMetrics(ctx, root, w, check); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.Put(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if err := h.Put(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prune(ctx, day.AddDate(0, 0, 3), history.Retention{DetailDays: 1, SampleDays: 1, DailyDays: 4, EndpointDays: 1}, false); err != nil {
		t.Fatal(err)
	}
	if err := check(h); err != nil {
		t.Fatal(err)
	}
	rows, err := h.Daily(ctx, w.Metric, w.From, w.To, history.MetricFilter{Port: "GE1/0/2"})
	if err != nil || len(rows) != 1 || rows[0].Count != 4 || rows[0].Interrupted || rows[0].Growth != "3" {
		t.Fatalf("continuous port: %+v, %v", rows, err)
	}
}

func TestLegacyMetricReadsDoNotInstallOrInferClocks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	db, err := sqlite.OpenWriter(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h, err := sqlite.NewHistory(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.11")}
	for n, batch := range []string{"a", "b"} {
		if err := h.Put(ctx, counterBatch(batch, day.Add(time.Duration(n)*time.Hour), id, uint64(n+1))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE hist_metric_clock; DROP TABLE hist_counter_clear; DROP TABLE hist_rate_window; UPDATE hist_day SET summary=CAST(json_remove(summary,'$.clocked') AS BLOB)`); err != nil {
		t.Fatal(err)
	}
	check := func(index *sqlite.History) error {
		raw, err := index.Samples(ctx, metrics.CRC, day, day.AddDate(0, 0, 1), history.MetricFilter{})
		if err != nil || len(raw) != 1 || len(raw[0].Points) != 2 || raw[0].Growth() != 1 {
			t.Fatal(raw, err)
		}
		daily, err := index.Daily(ctx, metrics.CRC, day, day.AddDate(0, 0, 1), history.MetricFilter{})
		if err != nil || len(daily) != 1 || daily[0].Growth != "1" || daily[0].Interrupted {
			t.Fatal(daily, err)
		}
		return nil
	}
	if err := sqlite.ReadHistory(ctx, root, check); err != nil {
		t.Fatal(err)
	}
	var installed bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name IN ('hist_metric_clock','hist_counter_clear','hist_rate_window'))").Scan(&installed); err != nil || installed {
		t.Fatalf("reader changed the legacy schema: %v, %v", installed, err)
	}
	h, err = sqlite.NewHistory(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(h); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM hist_metric_clock").Scan(&n); err != nil || n != 0 {
		t.Fatalf("inferred legacy observations: %d, %v", n, err)
	}
	if err := h.Put(ctx, counterBatch("b_replay", day.Add(time.Hour), id, 2)); err != nil {
		t.Fatal(err)
	}
	if err := check(h); err != nil {
		t.Fatal(err)
	}
	if err := h.Put(ctx, counterBatch("c", day.Add(2*time.Hour), id, 3)); err != nil {
		t.Fatal(err)
	}
	rows, err := h.Daily(ctx, metrics.CRC, day, day.AddDate(0, 0, 1), history.MetricFilter{})
	if err != nil || len(rows) != 1 || rows[0].Growth != "2" || rows[0].Interrupted {
		t.Fatal(rows, err)
	}
	// After raw expiry, replaying a known endpoint must not rewrite a
	// previously sealed day. Check both the pending overlay and the writer.
	if _, err := h.Prune(ctx, day.AddDate(0, 0, 3), history.Retention{DetailDays: 1, SampleDays: 1, DailyDays: 4, EndpointDays: 1}, false); err != nil {
		t.Fatal(err)
	}
	dup := counterBatch("a_replay", day, id, 1)
	w := sqlite.MetricWindow{Metric: metrics.CRC, From: day, To: day.AddDate(0, 0, 1), Daily: true, Pending: []string{"a_replay"}, Load: func(context.Context, string) (history.Projection, error) { return dup, nil }}
	sealed := func(index *sqlite.History) error {
		got, e := index.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
		if e != nil || len(got) != 1 || got[0].Growth != "2" || got[0].Interrupted {
			t.Fatal(got, e)
		}
		return nil
	}
	if err := sqlite.ReadMetrics(ctx, root, w, sealed); err != nil {
		t.Fatal(err)
	}
	if err := h.Put(ctx, dup); err != nil {
		t.Fatal(err)
	}
	if err := sealed(h); err != nil {
		t.Fatal(err)
	}

}

// A cleared counter may already exceed its old total. Rebuilding a bucket,
// copying it into a pending read and sealing it must agree with a direct trend.
func TestExplicitClearSurvivesHistory(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	db, err := sqlite.OpenWriter(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h, err := sqlite.NewHistory(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.12")}
	var projections []history.Projection
	var snapshots []metrics.Snapshot
	for n, batch := range []string{"old", "first", "late", "cleared", "end"} {
		p := counterBatch(batch, day.Add(time.Duration(n-1)*time.Hour), id, uint64(10*(n+1)))
		d := p.Ledger.Devices()[0]
		if n == 1 || n == 3 {
			d.Interfaces.Get("GE1/0/1").Counters.SinceClear = swtele.Some(10 * time.Minute)
		}
		p.Snapshot = metrics.From(batch, p.Manifest.At, []*swtele.Device{d})
		projections = append(projections, p)
		snapshots = append(snapshots, p.Snapshot)
	}
	checkSeries := func(rows []metrics.Series) {
		t.Helper()
		if len(rows) != 1 || len(rows[0].Points) != 5 || rows[0].Growth() != 20 || rows[0].Sustained() {
			t.Fatalf("invalid growth %+v", rows)
		}
		for _, n := range []int{1, 3} {
			if p := rows[0].Points[n]; !p.Reset || p.Delta.OK || p.PerHour.OK {
				t.Fatalf("clear counted as growth: %+v", p)
			}
		}
	}
	checkSeries(metrics.Trend(snapshots, metrics.CRC, nil, nil))
	for _, n := range []int{4, 3, 0, 1} {
		if err := h.Put(ctx, projections[n]); err != nil {
			t.Fatal(err)
		}
	}
	from, to := day.AddDate(0, 0, -1), day.AddDate(0, 0, 1)
	filter := history.MetricFilter{Host: id.Mgmt, Port: "GE1/0/1"}
	w := sqlite.MetricWindow{Metric: metrics.CRC, From: from, To: to, Filter: filter, Pending: []string{"late"}, Load: func(context.Context, string) (history.Projection, error) { return projections[2], nil }}
	daily := func(index *sqlite.History) error {
		rows, err := index.Daily(ctx, metrics.CRC, day, to, filter)
		if err != nil || len(rows) != 1 || rows[0].Growth != "20" || rows[0].Resets != 2 || rows[0].Intervals != 2 {
			t.Fatalf("daily %+v %v", rows, err)
		}
		return nil
	}
	samples := func(index *sqlite.History) error {
		rows, err := index.Samples(ctx, metrics.CRC, from, to, filter)
		if err != nil {
			return err
		}
		checkSeries(rows)
		return nil
	}
	if err := sqlite.ReadMetrics(ctx, root, w, samples); err != nil {
		t.Fatal(err)
	}
	w.Daily = true
	if err := sqlite.ReadMetrics(ctx, root, w, daily); err != nil {
		t.Fatal(err)
	}
	if err := h.Put(ctx, projections[2]); err != nil {
		t.Fatal(err)
	}
	if err := sqlite.ReadHistory(ctx, root, samples); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prune(ctx, day.AddDate(0, 0, 3), history.Retention{DetailDays: 1, SampleDays: 1, DailyDays: 5, EndpointDays: 1}, false); err != nil {
		t.Fatal(err)
	}
	if err := sqlite.ReadHistory(ctx, root, daily); err != nil {
		t.Fatal(err)
	}
	var retained int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM hist_counter_clear").Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("orphan clear records %d %v", retained, err)
	}
}
