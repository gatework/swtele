package bootstrap

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/adapter/store"
)

func TestArchivePreservesSameSecondBatchesAfterRotation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	home := t.TempDir()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	var ids []string
	var r *Resources
	versions := []string{"one", "two", "three", "four"}
	for _, version := range versions {
		var err error
		r, err = LoadSettings(ctx, nboot.Env{Home: home}, Settings{Disabled: true, Query: true, Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		st := r.App.Ledgers.(*store.Store)
		d := swtele.New(id, at)
		d.System.Version = version
		m, err := st.Save(ctx, at, "test", []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.Batch)
		if _, err := r.App.PruneFiles(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	points, err := sqlite.BatchPoints(ctx, r.database())
	if err != nil || len(points) != len(versions) {
		t.Fatalf("archive entries %d, want %d: %v", len(points), len(versions), err)
	}
	for i, batch := range ids {
		l, m, err := sqlite.LoadBatch(ctx, r.database(), points[batch])
		if err != nil || !m.At.Equal(at) || l.ByMgmt(id.Mgmt).System.Version != versions[i] {
			t.Fatalf("cannot replay version %q from %s: %v", versions[i], batch, err)
		}
	}
	if result, err := r.BackfillHistory(ctx); err != nil || result.Indexed != 0 || result.Skipped != 1 {
		t.Fatalf("unexpected repeat backfill %+v: %v", result, err)
	}
}

func TestBackfillAndPruneRejectCorruptCheckpoint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		damage string
	}{
		{"manifest", "UPDATE hist_batch SET manifest='{}' WHERE batch=?"},
		{"member", "DELETE FROM hist_member WHERE batch=?"},
		{"table", "UPDATE hist_member SET arp=fdb WHERE batch=?"},
		{"expiry flag", "UPDATE hist_batch SET detail=0 WHERE batch=?"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkDamagedPublication(t, tc.damage)
		})
	}
}

func checkDamagedPublication(t *testing.T, damage string) {
	t.Helper()
	ctx := t.Context()
	r, err := LoadSettings(ctx, nboot.Env{Home: t.TempDir()}, Settings{Disabled: true, Query: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	r.App.Retain = 1
	st := r.App.Ledgers.(*store.Store)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	d := swtele.New(id, at)
	// Both tables must exist for the swapped-reference corruption case.
	d.Observe(swtele.DimARP, evidence.StatusComplete)
	d.Observe(swtele.DimMAC, evidence.StatusComplete)
	d.Collect(swtele.DimARP, at)
	d.Collect(swtele.DimMAC, at)
	first, err := st.Save(ctx, at, "first", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(ctx, at, "next", []*swtele.Device{d}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.BackfillHistory(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.syncArchive(ctx, nil, true); !errors.Is(err, sqlite.ErrGenerationChanged) {
		t.Fatalf("file-only preview mixed generations: %v", err)
	}
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, damage, first.Batch); err != nil {
		t.Fatal(err)
	}
	if _, err := r.BackfillHistory(ctx); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Fatalf("corrupt archive backfill: %v", err)
	}
	for _, preview := range []bool{true, false} {
		if _, err := r.PruneHistory(ctx, at, preview); !errors.Is(err, sqlite.ErrBatchConflict) {
			t.Fatalf("prune preview=%t: %v", preview, err)
		}
		if _, err := st.Manifest(ctx, first.Batch); err != nil {
			t.Fatalf("lost recoverable file: %v", err)
		}
	}
}

func TestLatestSurvivesClockRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r, err := LoadSettings(ctx, nboot.Env{Home: t.TempDir()}, Settings{Disabled: true, Query: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	st := r.App.Ledgers.(*store.Store)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	save := func(when time.Time) string {
		t.Helper()
		d := swtele.New(device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}, when)
		m, err := st.Save(ctx, when, "clock", []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return m.Batch
	}
	first := save(at)
	last := save(at.Add(-time.Hour))
	check := func(indexed bool) {
		t.Helper()
		for _, tc := range []struct {
			at   time.Time
			want string
		}{{time.Time{}, last}, {at, first}, {at.Add(-time.Minute), last}} {
			b, ok, err := r.Archive().SelectBatch(ctx, "", tc.at)
			if err != nil || !ok || b.Batch != tc.want {
				t.Errorf("select at %v: got %s want %s: %v", tc.at, b.Batch, tc.want, err)
			}
			v, err := r.HistoricalBatch(ctx, tc.at)
			if err != nil {
				t.Fatal(err)
			}
			if v.Manifest.Batch != tc.want {
				t.Errorf("replay at %v: got %s want %s", tc.at, v.Manifest.Batch, tc.want)
			}
			if indexed {
				p, err := sqlite.BatchAt(ctx, r.database(), tc.at)
				if err != nil || p.ID != tc.want {
					t.Errorf("indexed at %v: got %s want %s: %v", tc.at, p.ID, tc.want, err)
				}
			}
		}
	}
	check(false)
	if _, err := r.App.PruneFiles(ctx, 1); err != nil {
		t.Fatal(err)
	}
	check(true)
}

func TestPruneRejectsSwappedDeviceBeforeRemovingFiles(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r, err := LoadSettings(ctx, nboot.Env{Home: t.TempDir()}, Settings{Disabled: true, Query: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	r.App.Retain = 1
	st := r.App.Ledgers.(*store.Store)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var ids []string
	for _, version := range []string{"first", "second", "last"} {
		d := swtele.New(device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
		d.System.Version = version
		m, err := st.Save(ctx, at, "source", []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.Batch)
	}
	if _, err := r.BackfillHistory(ctx); err != nil {
		t.Fatal(err)
	}
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		t.Fatal(err)
	}
	// Each model has a valid content address and belongs to the same host.
	// The later publication must not be able to replace the earlier one.
	_, err = db.ExecContext(ctx, "UPDATE hist_member SET device=(SELECT device FROM hist_member WHERE batch=?) WHERE batch=?", ids[2], ids[1])
	if err = errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	for _, preview := range []bool{true, false} {
		if _, err := r.PruneHistory(ctx, at, preview); !errors.Is(err, sqlite.ErrBatchConflict) {
			t.Errorf("preview=%t: wanted member conflict, got %v", preview, err)
		}
	}
	if _, err := r.App.PruneFiles(ctx, 1); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Errorf("automatic rotation: %v", err)
	}
	for _, id := range ids {
		if _, err := st.Manifest(ctx, id); err != nil {
			t.Fatalf("recoverable file %s lost: %v", id, err)
		}
	}
}
