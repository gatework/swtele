package sqlite_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

func TestEndpointRevisionReplaysFrozenScopes(t *testing.T) {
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
	at := time.Unix(1700000000, 0).UTC()
	m := ledger.Manifest{Schema: swtele.Schema, Batch: "batch", At: at, ExternalDigest: evidence.DigestOf([]byte("frozen"))}
	merged := locate.Sighting{IP: netip.MustParseAddr("192.0.2.1"), MAC: swtele.MAC{2, 0, 0, 0, 0, 1}, ObservedAt: at, Level: "wireless_ap", VRF: "blue", Associations: []locate.Association{{Source: "blue"}, {Source: "red"}}}
	v := history.Projection{Ledger: ledger.New(m.Batch, at, nil), Manifest: m}
	v.Sightings = []locate.Sighting{merged}
	if err := h.Put(ctx, v); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE hist_endpoint_revision SET revision=4 WHERE batch=?", m.Batch); err != nil {
		t.Fatal(err)
	}
	blue, red := merged, merged
	blue.Associations, red.Associations = merged.Associations[:1], merged.Associations[1:]
	red.VRF = "red"
	expectScopes := func(rows []locate.Sighting, err error) {
		t.Helper()
		if err != nil || len(rows) != 2 || rows[0].VRF != "blue" || rows[1].VRF != "red" ||
			len(rows[0].Associations) != 1 || rows[0].Associations[0].Source != "blue" {
			t.Fatalf("repaired scopes: %+v, %v", rows, err)
		}
	}
	replay := func(sqlite.BatchPoint) ([]locate.Sighting, error) { return []locate.Sighting{blue, red}, nil }
	expectScopes(h.WindowAttachments(ctx, merged.IP.String(), "", time.Time{}, time.Time{}, replay))
	if err := h.RepairEndpoints(ctx, m.Batch, []locate.Sighting{blue, red}); err != nil {
		t.Fatal(err)
	}
	expectScopes(h.WindowAttachments(ctx, merged.IP.String(), "", time.Time{}, time.Time{}, func(sqlite.BatchPoint) ([]locate.Sighting, error) {
		t.Fatal("a current projection requested reconstruction")
		return nil, nil
	}))
}

func TestEndpointRevisionReplaysOlderWiredEvidenceUntilRepair(t *testing.T) {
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
	at := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	for i, batch := range []string{"expired", "old4", "old5", "old7", "old8", "current", "future"} {
		when := at.Add(time.Duration(i) * time.Hour)
		m := ledger.Manifest{Batch: batch, Schema: swtele.Schema, At: when}
		s := locate.Sighting{IP: netip.MustParseAddr("192.0.2.13"), MAC: swtele.MAC{2, 0, 0, 0, 0, 13}, ObservedAt: when, Device: batch}
		if err := h.Put(ctx, history.Projection{Manifest: m, Ledger: ledger.New(batch, when, nil), Sightings: []locate.Sighting{s}}); err != nil {
			t.Fatal(err)
		}
		if batch != "current" {
			revision := map[string]int{"expired": 5, "old4": 4, "old5": 5, "old7": 7, "old8": 8, "future": locate.EndpointRevision + 1}[batch]
			if _, err := db.ExecContext(ctx, "UPDATE hist_endpoint_revision SET revision=? WHERE batch=?", revision, batch); err != nil {
				t.Fatal(err)
			}
		}
	}
	policy := history.DefaultRetention()
	policy.DetailDays = 1
	if _, err := h.Prune(ctx, at.Add(24*time.Hour+time.Minute), policy, false); err != nil {
		t.Fatal(err)
	}
	pending := func() {
		t.Helper()
		rows, err := h.PendingEndpoints(ctx)
		if err != nil || len(rows) != 4 || rows[0] != "old4" || rows[1] != "old5" || rows[2] != "old7" || rows[3] != "old8" {
			t.Fatalf("pending %v, %v", rows, err)
		}
	}
	pending()
	chosen := sqlite.BatchPoint{ID: "old5", At: at.Add(2 * time.Hour), Detail: true}
	rows, missing, err := h.AttachmentRecordsThrough(ctx, chosen, "", "")
	if err != nil || len(rows) != 1 || rows[0].Batch != "expired" || len(missing) != 2 {
		t.Fatalf("stale view rows=%v missing=%v err=%v", rows, missing, err)
	}
	n := 0
	window, err := h.WindowAttachments(ctx, "", "", time.Time{}, time.Time{}, func(sqlite.BatchPoint) ([]locate.Sighting, error) { n++; return nil, nil })
	if err != nil || len(window) != 3 || n != 4 {
		t.Fatalf("read-only replay rows=%d replays=%d err=%v", len(window), n, err)
	}
	pending()
	for _, batch := range []string{"expired", "old4", "old5", "old7", "old8", "current", "future"} {
		if err := h.RepairEndpoints(ctx, batch, nil); err != nil {
			t.Fatal(err)
		}
	}
	if rows, err := h.PendingEndpoints(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("remaining repairs %v: %v", rows, err)
	}
	window, err = h.WindowAttachments(ctx, "", "", time.Time{}, time.Time{}, nil)
	if err != nil || len(window) != 3 {
		t.Fatalf("repaired rows=%d err=%v", len(window), err)
	}
	var current int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM hist_endpoint_revision WHERE revision=?", locate.EndpointRevision).Scan(&current); err != nil || current != 5 {
		t.Fatalf("expected a new publication and four repaired at revision %d, got %d: %v", locate.EndpointRevision, current, err)
	}
}
