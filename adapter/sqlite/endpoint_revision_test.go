package sqlite_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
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
	v := &workflow.View{Ledger: ledger.New(m.Batch, at, nil), Manifest: m}
	if err := h.Put(ctx, workflow.ArchiveBatch{View: v, Sightings: []locate.Sighting{merged}}); err != nil {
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
