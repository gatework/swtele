package sqlite_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

func TestAttachmentRecordsRespectPublicationOrderAfterClockRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := sqlite.OpenWriter(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h, err := sqlite.NewHistory(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first := ledger.Manifest{Schema: swtele.Schema, Batch: "a", At: at.Add(time.Hour)}
	next := ledger.Manifest{Schema: swtele.Schema, Batch: "b", At: at}
	// An interrupted first publication may be indexed after the newer one.
	// A duplicate sample must still belong to the first publication.
	input := []sqlite.PublishedSighting{}
	for _, m := range []ledger.Manifest{next, first} {
		s := locate.Sighting{
			IP: netip.MustParseAddr("192.0.2.10"), MAC: swtele.MAC{2, 0, 0, 0, 0, 1},
			ObservedAt: at, Device: m.Batch,
		}
		input = append(input, sqlite.PublishedSighting{Sighting: s, Batch: m.Batch, Published: m.At})
		p := history.Projection{
			Manifest: m, Ledger: ledger.New(m.Batch, m.At, nil), Sightings: []locate.Sighting{s},
		}
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if rows := sqlite.OrderedAttachments(input); len(rows) != 1 || rows[0].Device != first.Batch {
		t.Fatalf("file replay reassigned the first sample: %+v", rows)
	}
	rows, err := h.SightingsThrough(ctx, first)
	if err != nil || len(rows) != 1 || rows[0].Batch != first.Batch || rows[0].Sighting.Device != first.Batch {
		t.Fatalf("first publication lost its sample: %+v, %v", rows, err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM hist_endpoint_revision"); err != nil {
		t.Fatal(err)
	}
	chosen := sqlite.BatchPoint{ID: first.Batch, At: first.At}
	_, pending, err := h.AttachmentRecordsThrough(ctx, chosen, "", "")
	if err != nil || len(pending) != 1 || pending[0].ID != first.Batch {
		t.Fatalf("replay included a future publication: %+v, %v", pending, err)
	}
}

func TestPendingFileDoesNotReviveExpiredAttachment(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	s := locate.Sighting{IP: netip.MustParseAddr("192.0.2.17"), MAC: swtele.MAC{2, 0, 0, 0, 0, 17}, ObservedAt: at}
	m := ledger.Manifest{Schema: swtele.Schema, Batch: "saved", At: at}
	files := []sqlite.PublishedSighting{{Batch: m.Batch, Published: m.At, Sighting: s}}
	if err := h.Put(ctx, history.Projection{Manifest: m, Ledger: ledger.New(m.Batch, m.At, nil), Sightings: []locate.Sighting{s}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prune(ctx, at.AddDate(2, 0, 0), history.DefaultRetention(), false); err != nil {
		t.Fatal(err)
	}
	got, err := h.WindowAttachmentsWithFiles(ctx, s.IP.String(), "", time.Time{}, time.Time{}, nil, files)
	if err != nil || len(got) != 0 {
		t.Fatalf("stale pending list resurrected an endpoint: %v %v", got, err)
	}
}

func TestPendingAttachmentWindowAppliesSampleAndAddressFilters(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	want := locate.Sighting{IP: netip.MustParseAddr("192.0.2.17"), MAC: swtele.MAC{2, 0, 0, 0, 0, 17}, ObservedAt: at}
	earlier, later, otherIP, otherMAC := want, want, want, want
	earlier.ObservedAt = at.Add(-time.Nanosecond)
	later.ObservedAt = at.Add(time.Hour)
	otherIP.IP = netip.MustParseAddr("192.0.2.18")
	otherMAC.MAC[5]++
	var files []sqlite.PublishedSighting
	for _, s := range []locate.Sighting{earlier, later, otherIP, otherMAC, want} {
		files = append(files, sqlite.PublishedSighting{Batch: "pending", Published: at.Add(3 * time.Hour), Sighting: s})
	}
	got, err := h.WindowAttachmentsWithFiles(ctx, want.IP.String(), want.MAC.String(), at, later.ObservedAt, nil, files)
	if err != nil || len(got) != 1 || got[0].IP != want.IP || got[0].MAC != want.MAC || !got[0].ObservedAt.Equal(at) {
		t.Fatalf("pending observations outside selection: %v %v", got, err)
	}
}
