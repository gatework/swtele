package sqlite_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/metrics"
)

func TestRateWindowsAcrossPendingAndSealedDays(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, h := metricArchive(t)
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.11")}
	build := func(n int, window time.Duration) history.Projection {
		at := day.Add(time.Duration(n) * time.Hour)
		p := counterBatch([]string{"early", "middle", "late"}[n], at, id, uint64(n))
		d := p.Ledger.Devices()[0]
		d.Observe(swtele.DimRates, evidence.StatusComplete)
		d.Collect(swtele.DimRates, at)
		i := d.Interfaces.Get("GE1/0/1")
		i.Rates = swtele.Rates{Window: window, InBps: swtele.Some(float64(n)), OutBps: swtele.Some(float64(n + 1))}
		i.Counters.In.Discards = swtele.Some(uint64(1<<54 + n))
		p.Snapshot = metrics.From(p.Manifest.Batch, at, p.Ledger.Devices())
		return p
	}
	for _, n := range []int{2, 0} {
		if err := h.Put(ctx, build(n, time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	pending := build(1, 5*time.Minute)
	w := sqlite.MetricWindow{Metric: metrics.InBPS, From: day, To: day.AddDate(0, 0, 1), Pending: []string{"middle"}, Load: func(context.Context, string) (history.Projection, error) { return pending, nil }}
	check := func(index *sqlite.History) error {
		if w.Daily {
			items, err := index.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
			if err != nil || len(items) != 1 || !items[0].Interrupted || items[0].WindowSeconds != 0 || items[0].Mean != nil || items[0].Count != 3 || items[0].Min.String() != "0" || items[0].Max.String() != "2" {
				t.Fatalf("daily mixed windows: %+v %v", items, err)
			}
		} else {
			items, err := index.Samples(ctx, w.Metric, w.From, w.To, w.Filter)
			if err != nil || len(items) != 1 || len(items[0].Points) != 3 || items[0].Sustained() {
				t.Fatalf("raw mixed windows: %+v %v", items, err)
			}
			for n, p := range items[0].Points {
				if p.WindowSeconds != []float64{60, 300, 60}[n] || p.AfterGap != (n > 0) {
					t.Fatalf("wrong window: %+v", p)
				}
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
	pending = build(1, time.Minute)
	same := func(index *sqlite.History) error {
		days, err := index.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
		if err != nil || len(days) != 1 || days[0].WindowSeconds != 60 || days[0].Interrupted || days[0].Mean == nil || *days[0].Mean != 1 {
			t.Fatalf("consistent day: %+v %v", days, err)
		}
		return nil
	}
	if err := sqlite.ReadMetrics(ctx, root, w, same); err != nil {
		t.Fatal(err)
	}
	if err := h.Put(ctx, build(1, 5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prune(ctx, day.AddDate(0, 0, 3), history.Retention{DetailDays: 1, SampleDays: 1, DailyDays: 4, EndpointDays: 1}, false); err != nil {
		t.Fatal(err)
	}
	if err := check(h); err != nil {
		t.Fatal(err)
	}
	counts, err := h.Daily(ctx, metrics.InDiscards, w.From, w.To, w.Filter)
	if err != nil || len(counts) != 1 || counts[0].Growth != "2" || counts[0].Intervals != 2 || counts[0].Resets != 0 {
		t.Fatalf("counter: %+v %v", counts, err)
	}
}

func TestLegacyRateWindowsRemainUnknown(t *testing.T) {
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
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for n, batch := range []string{"first", "second"} {
		at := day.Add(time.Duration(n) * time.Hour)
		p := counterBatch(batch, at, device.Device{Mgmt: netip.MustParseAddr("192.0.2.10")}, 0)
		d := p.Ledger.Devices()[0]
		d.Observe(swtele.DimRates, evidence.StatusComplete)
		d.Collect(swtele.DimRates, at)
		i := d.Interfaces.Get("GE1/0/1")
		i.Oper, i.Speed = swtele.StateUp, swtele.Some[uint64](100)
		i.Rates = swtele.Rates{Window: time.Minute, InBps: swtele.Some(float64(n))}
		p.Snapshot = metrics.From(batch, at, p.Ledger.Devices())
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	// A released archive has no per-point period, no day period, and no
	// persisted in_bps series. Reading it must not populate any of these.
	if _, err := db.ExecContext(ctx, "DROP TABLE hist_rate_window; DELETE FROM hist_sample WHERE metric='in_bps'; DELETE FROM hist_day WHERE metric='in_bps'; UPDATE hist_day SET summary=CAST(json_remove(summary,'$.window_seconds') AS BLOB)"); err != nil {
		t.Fatal(err)
	}
	if err := sqlite.ReadHistory(ctx, root, func(index *sqlite.History) error {
		for _, m := range []metrics.Metric{metrics.Util, metrics.InBPS} {
			raw, err := index.Samples(ctx, m, day, day.AddDate(0, 0, 1), history.MetricFilter{})
			if err != nil {
				return err
			}
			daily, err := index.Daily(ctx, m, day, day.AddDate(0, 0, 1), history.MetricFilter{})
			if err != nil {
				return err
			}
			if m == metrics.InBPS {
				if len(raw)+len(daily) > 0 {
					t.Fatal(raw, daily)
				}
				continue
			}
			if len(raw) != 1 || len(raw[0].Points) != 2 || !raw[0].Points[1].AfterGap || raw[0].Points[1].WindowSeconds != 0 || len(daily) != 1 || !daily[0].Interrupted || daily[0].Mean != nil {
				t.Fatal(raw, daily)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var installed bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='hist_rate_window')").Scan(&installed); err != nil || installed {
		t.Fatal(installed, err)
	}
}
