package sqlite_test

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/metrics"
)

func metricArchive(t *testing.T) (string, *sqlite.History) {
	t.Helper()
	root := t.TempDir()
	db, err := sqlite.OpenWriter(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	h, err := sqlite.NewHistory(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return root, h
}

func TestPendingMetricRetryDoesNotReviveExpiredSamples(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, h := metricArchive(t)
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	p := counterBatch("pending", at, device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.2")}, 17)
	loads, visits := 0, 0
	w := sqlite.MetricWindow{Metric: metrics.CRC, Pending: []string{p.Manifest.Batch}}
	w.Load = func(context.Context, string) (history.Projection, error) {
		loads++
		if loads > 1 {
			return history.Projection{}, fs.ErrNotExist
		}
		// The archive changes after the initial list of unindexed files.
		if err := h.Put(ctx, p); err != nil {
			return history.Projection{}, err
		}
		if _, err := h.Prune(ctx, at.AddDate(2, 0, 0), history.DefaultRetention(), false); err != nil {
			return history.Projection{}, err
		}
		return p, nil
	}
	var series []metrics.Series
	err := sqlite.ReadMetrics(ctx, root, w, func(index *sqlite.History) error {
		visits++
		var err error
		series, err = index.Samples(ctx, w.Metric, time.Time{}, time.Time{}, w.Filter)
		return err
	})
	if err != nil || loads != 1 || visits != 1 || len(series) != 0 {
		t.Fatalf("loads=%d visits=%d series=%v error=%v", loads, visits, series, err)
	}
}

func TestPendingMetricMissingFileIsAnError(t *testing.T) {
	t.Parallel()
	root, _ := metricArchive(t)
	w := sqlite.MetricWindow{Metric: metrics.CRC, Pending: []string{"missing"},
		Load: func(context.Context, string) (history.Projection, error) { return history.Projection{}, fs.ErrNotExist }}
	err := sqlite.ReadMetrics(t.Context(), root, w, func(*sqlite.History) error { t.Fatal("visited missing batch"); return nil })
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing pending file: %v", err)
	}
}

func TestPendingMetricWithoutArchiveLeavesRootUntouched(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p := counterBatch("pending", at, device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.2")}, 17)
	w := sqlite.MetricWindow{Metric: metrics.CRC, Pending: []string{p.Manifest.Batch},
		Load: func(context.Context, string) (history.Projection, error) { return p, nil }}
	readProtected(t, root, func() {
		var got []metrics.Series
		err := sqlite.ReadMetrics(ctx, root, w, func(h *sqlite.History) error {
			var err error
			got, err = h.Samples(ctx, w.Metric, w.From, w.To, w.Filter)
			return err
		})
		if err != nil || len(got) != 1 || len(got[0].Points) != 1 || got[0].Points[0].Value != "17" {
			t.Fatalf("file-only series=%v error=%v", got, err)
		}
	})
}

func TestPendingMetricsSkipArchivedBatchesAtScale(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, h := metricArchive(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p := counterBatch("done", at, device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.4")}, 23)
	if err := h.Put(ctx, p); err != nil {
		t.Fatal(err)
	}
	// More identifiers than SQLite accepts as individual host parameters.
	w := sqlite.MetricWindow{Metric: metrics.CRC, Pending: make([]string, 33000)}
	for i := range w.Pending {
		w.Pending[i] = "done"
	}
	w.Load = func(context.Context, string) (history.Projection, error) {
		return history.Projection{}, errors.New("reloaded archived publication")
	}
	n := 0
	err := sqlite.ReadMetrics(ctx, root, w, func(index *sqlite.History) error {
		got, err := index.Samples(ctx, w.Metric, time.Time{}, time.Time{}, w.Filter)
		n = len(got)
		return err
	})
	if err != nil || n != 1 {
		t.Fatalf("series=%d error=%v", n, err)
	}
}

func TestPendingMetricWindowFiltersBeforeStorage(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, h := metricArchive(t)
	at := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	edge := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	other := device.Device{ID: "other", Mgmt: netip.MustParseAddr("192.0.2.2")}
	if err := h.Put(ctx, counterBatch("archived", at, edge, 2)); err != nil {
		t.Fatal(err)
	}
	input := []history.Projection{
		counterBatch("early", at.Add(-time.Hour), edge, 1),
		counterBatch("selected", at.Add(time.Hour), edge, 3),
		counterBatch("other", at.Add(time.Hour), other, 4),
		counterBatch("late", at.Add(2*time.Hour), edge, 5),
	}
	d := input[1].Snapshot.Devices[edge.Mgmt.String()]
	d.Ports["GE1/0/2"] = d.Ports["GE1/0/1"]
	w := sqlite.MetricWindow{Metric: metrics.CRC, From: at, To: at.Add(2 * time.Hour), Filter: history.MetricFilter{Host: edge.Mgmt, Port: "GigabitEthernet1/0/1"}}
	for _, p := range input {
		w.Pending = append(w.Pending, p.Manifest.Batch)
	}
	w.Load = func(_ context.Context, id string) (history.Projection, error) {
		for _, p := range input {
			if p.Manifest.Batch == id {
				return p, nil
			}
		}
		return history.Projection{}, fs.ErrNotExist
	}
	var got []metrics.Series
	readProtected(t, root, func() {
		err := sqlite.ReadMetrics(ctx, root, w, func(index *sqlite.History) error {
			counts, err := index.Counts(ctx)
			if err != nil {
				return err
			}
			if counts.Samples != 2 || counts.Daily != 1 {
				t.Errorf("unrelated observations staged: %+v", counts)
			}
			got, err = index.Samples(ctx, w.Metric, w.From, w.To, w.Filter)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	for _, p := range input {
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	want, err := h.Samples(ctx, w.Metric, w.From, w.To, w.Filter)
	if err != nil || len(got) != 1 || len(got[0].Points) != 2 || !reflect.DeepEqual(got, want) {
		t.Fatalf("pending=%v archived=%v error=%v", got, want, err)
	}
}

func TestPendingMetricDailyPreservesPredecessorAndLateSamples(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		offset int
		value  uint64
		growth string
	}{
		{"older than retained predecessor", -30, 2, "12"},
		{"newer than retained predecessor", -1, 10, "10"},
		{"same timestamp as predecessor", -3, 12, "12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			root, h := metricArchive(t)
			edge := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.7")}
			point := func(id string, hour int, v uint64) history.Projection {
				return counterBatch(id, day.Add(time.Duration(hour)*time.Hour), edge, v)
			}
			for _, p := range []history.Projection{point("a", -72, 1), point("b", -3, 8), point("c", 2, 14), point("d", 4, 20)} {
				if err := h.Put(ctx, p); err != nil {
					t.Fatal(err)
				}
			}
			files := []history.Projection{point("e", tc.offset, tc.value), point("f", 3, 17), point("g", 2, 92), point("h", 28, 62)}
			w := sqlite.MetricWindow{Metric: metrics.CRC, Daily: true, From: day, To: day.Add(24 * time.Hour)}
			for _, p := range files {
				w.Pending = append(w.Pending, p.Manifest.Batch)
			}
			w.Load = func(_ context.Context, id string) (history.Projection, error) {
				for _, p := range files {
					if p.Manifest.Batch == id {
						return p, nil
					}
				}
				return history.Projection{}, fs.ErrNotExist
			}
			var got []history.DailyMetric
			err := sqlite.ReadMetrics(ctx, root, w, func(index *sqlite.History) error {
				var err error
				got, err = index.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range files {
				if err := h.Put(ctx, p); err != nil {
					t.Fatal(err)
				}
			}
			want, err := h.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
			if err != nil || len(got) != 1 || got[0].Growth != tc.growth || got[0].Count != 3 || !reflect.DeepEqual(got, want) {
				t.Fatalf("pending=%+v archived=%+v err=%v", got, want, err)
			}
		})
	}
}

func TestPendingMetricRetryWhenArchiveAppears(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	p := counterBatch("pending", at, device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.2")}, 17)
	w := sqlite.MetricWindow{Metric: metrics.CRC, Pending: []string{p.Manifest.Batch}}
	w.Load = func(context.Context, string) (history.Projection, error) {
		db, err := sqlite.OpenWriter(ctx, root)
		if err != nil {
			return history.Projection{}, err
		}
		defer db.Close()
		h, err := sqlite.NewHistory(ctx, db)
		if err != nil {
			return history.Projection{}, err
		}
		if err := h.Put(ctx, p); err != nil {
			return history.Projection{}, err
		}
		if _, err := h.Prune(ctx, at.AddDate(2, 0, 0), history.DefaultRetention(), false); err != nil {
			return history.Projection{}, err
		}
		return p, nil
	}
	visits := 0
	err := sqlite.ReadMetrics(ctx, root, w, func(h *sqlite.History) error {
		visits++
		s, err := h.Samples(ctx, w.Metric, w.From, w.To, w.Filter)
		if len(s) != 0 {
			t.Errorf("newly archived point reappeared after expiry: %v", s)
		}
		return err
	})
	if err != nil || visits != 1 {
		t.Fatalf("visits=%d, err=%v", visits, err)
	}
}

func TestPendingMetricDailyLoadsOnlyAffectedOpenDays(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, h := metricArchive(t)
	day := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	edge := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.8")}
	point := func(id string, hour int, v uint64) history.Projection {
		return counterBatch(id, day.Add(time.Duration(hour)*time.Hour), edge, v)
	}
	for _, p := range []history.Projection{point("a", -96, 1), point("b", -72, 8), point("c", -48, 14), point("d", 0, 20), point("e", 24, 23)} {
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.Prune(ctx, day.AddDate(0, 0, 1), history.Retention{DetailDays: 7, SampleDays: 2, DailyDays: 7, EndpointDays: 7}, false); err != nil {
		t.Fatal(err)
	}
	files := []history.Projection{point("f", -45, 15), point("g", 3, 21)}
	w := sqlite.MetricWindow{Metric: metrics.CRC, Daily: true, From: day.Add(-48 * time.Hour), To: day.Add(48 * time.Hour), Pending: []string{"f", "g"}}
	w.Load = func(_ context.Context, id string) (history.Projection, error) {
		if id == "f" {
			return files[0], nil
		}
		return files[1], nil
	}
	var got []history.DailyMetric
	err := sqlite.ReadMetrics(ctx, root, w, func(index *sqlite.History) error {
		counts, err := index.Counts(ctx)
		if err != nil {
			return err
		}
		if counts.Samples != 2 || counts.Daily != 4 {
			t.Errorf("unexpected workspace totals: %+v", counts)
		}
		got, err = index.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range files {
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	want, err := h.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
	if err != nil || len(got) != 3 || got[0].Count != 1 || got[0].Growth != "6" || !reflect.DeepEqual(got, want) {
		t.Fatalf("pending=%+v archived=%+v err=%v", got, want, err)
	}
}

// A late import may predate a pruned baseline. It cannot replace the more
// recent observation retained on the first surviving day.
func TestPendingMetricDailyPrefersNewerRetainedCarry(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, h := metricArchive(t)
	day := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	edge := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.11")}
	policy := history.Retention{DetailDays: 1, SampleDays: 1, DailyDays: 2, EndpointDays: 1}
	now := day.Add(24 * time.Hour)
	for _, p := range []history.Projection{counterBatch("a", day.Add(-48*time.Hour), edge, 10), counterBatch("b", day, edge, 25)} {
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.Prune(ctx, now, policy, false); err != nil {
		t.Fatal(err)
	}
	late := counterBatch("late", day.Add(-72*time.Hour), edge, 2)
	w := sqlite.MetricWindow{Metric: metrics.CRC, Daily: true, From: day, To: now, Pending: []string{"late"},
		Load: func(context.Context, string) (history.Projection, error) { return late, nil }}
	check := func(index *sqlite.History) error {
		got, err := index.Daily(ctx, w.Metric, w.From, w.To, w.Filter)
		if err != nil {
			return err
		}
		if len(got) != 1 || got[0].Growth != "15" || got[0].ElapsedSeconds != (48*time.Hour).Seconds() {
			t.Errorf("older import replaced retained baseline: %+v", got)
		}
		return nil
	}
	if err := sqlite.ReadMetrics(ctx, root, w, check); err != nil {
		t.Fatal(err)
	}
	if err := h.Put(ctx, late); err != nil {
		t.Fatal(err)
	}
	if err := check(h); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prune(ctx, now, policy, false); err != nil {
		t.Fatal(err)
	}
	if err := check(h); err != nil {
		t.Fatal(err)
	}
}

func TestManagedMetricWorkspace(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, _ := metricArchive(t)
	tmp := filepath.Join(t.TempDir(), "run", "swtele", "tmp")
	p := counterBatch("pending", time.Now().UTC(), device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.4")}, 17)
	w := sqlite.MetricWindow{Metric: metrics.CRC, TempDir: tmp}
	if err := sqlite.ReadMetrics(ctx, root, w, func(*sqlite.History) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unnecessary workspace: %v", err)
	}
	w.Pending = []string{p.Manifest.Batch}
	for _, loadErr := range []error{nil, fs.ErrNotExist} {
		loaded := false
		w.Load = func(context.Context, string) (history.Projection, error) {
			loaded = true
			paths, err := filepath.Glob(filepath.Join(tmp, "metrics-*", "window.sqlite"))
			if err != nil || len(paths) != 1 {
				t.Fatalf("workspace %v: %v", paths, err)
			}
			for name, mode := range map[string]fs.FileMode{paths[0]: 0600, filepath.Dir(paths[0]): 0700} {
				if st, err := os.Stat(name); err != nil || st.Mode().Perm() != mode {
					t.Fatalf("non-private workspace %s: %v", name, err)
				}
			}
			return p, loadErr
		}
		err := sqlite.ReadMetrics(ctx, root, w, func(h *sqlite.History) error {
			rows, err := h.Samples(ctx, w.Metric, time.Time{}, time.Time{}, w.Filter)
			if err == nil && len(rows) == 0 {
				t.Error("pending measurement missing")
			}
			return err
		})
		if !loaded || !errors.Is(err, loadErr) {
			t.Fatalf("load=%t returned %v, expected %v", loaded, err, loadErr)
		}
		if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
			t.Fatalf("workspace leaked %v: %v", entries, err)
		}
	}
}
