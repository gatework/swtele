package sightings_test

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sightings"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

func TestRecord(t *testing.T) {
	t.Parallel()
	s, err := sightings.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mac, _ := swtele.ParseMAC("aaaa-0000-0001")
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if recs, err := s.Records(t.Context(), "", "192.0.2.10", ""); err != nil || recs != nil {
		t.Fatalf("unpublished journal = %+v, %v", recs, err)
	}
	if _, err := s.Record(t.Context(), ledger.Manifest{At: at, Batch: "b0", Previous: ""}, nil, 0); err != nil {
		t.Fatal(err)
	}
	if recs, err := s.Records(t.Context(), "", "192.0.2.10", ""); err != nil || recs == nil || len(recs) != 0 {
		t.Fatalf("published empty journal = %+v, %v", recs, err)
	}
	seen := func(when time.Time, port string) []locate.Sighting {
		return []locate.Sighting{{ObservedAt: when, IP: netip.MustParseAddr("192.0.2.10"), MAC: mac, Device: "sw1", Mgmt: "192.0.2.1", Port: port}}
	}
	if m, err := s.Record(t.Context(), ledger.Manifest{At: at, Batch: "b1", Previous: "b0"}, seen(at, "GE1/0/1"), 0); err != nil || len(m) != 0 {
		t.Fatalf("first = %v, %v", m, err)
	}
	m, err := s.Record(t.Context(), ledger.Manifest{At: at.Add(time.Hour), Batch: "b2", Previous: "b1"}, seen(at.Add(time.Hour), "GE1/0/2"), 0)
	if err != nil || len(m) != 1 || m[0].From.Port != "GE1/0/1" || m[0].To.Port != "GE1/0/2" {
		t.Fatalf("move = %v, %v", m, err)
	}
	recs, err := s.Records(t.Context(), "", "", "aaaa-0000-0001")
	if err != nil || len(recs) != 1 || !recs[0].First.Equal(at) || len(recs[0].Moves) != 1 || recs[0].Place.Port != "GE1/0/2" {
		t.Fatalf("find = %+v, %v", recs, err)
	}
	// Unseen for longer than keep: dropped from this published journal.
	if _, err := s.Record(t.Context(), ledger.Manifest{At: at.Add(100 * 24 * time.Hour), Batch: "b3", Previous: "b2"}, nil, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if recs, err := s.Records(t.Context(), "", "192.0.2.10", ""); err != nil || recs == nil || len(recs) != 0 {
		t.Errorf("stale record kept: %+v", recs)
	}
}

func TestJournalGapRequiresRestore(t *testing.T) {
	t.Parallel()
	s, err := sightings.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, m := range []ledger.Manifest{{Batch: "a"}, {Batch: "c", Previous: "b"}, {Batch: "b", Previous: "a"}, {Batch: "d", Previous: "c"}} {
		if _, err := s.Record(ctx, m, nil, 0); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Records(ctx, "d", "", ""); err != nil || got != nil {
		t.Fatal("incomplete journal reported current", got, err)
	}
	for _, id := range []string{"d", "b"} {
		if err := s.Restore(ctx, ledger.Manifest{Batch: id}, nil, 0); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Records(ctx, "d", "", ""); err != nil || got == nil {
		t.Fatal("journal rolled back", got, err)
	}
}

func TestClockRollbackCannotCertifyUnrefreshedFutureSightings(t *testing.T) {
	t.Parallel()
	s, err := sightings.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seen := locate.Sighting{
		IP: netip.MustParseAddr("192.0.2.10"), MAC: swtele.MAC{2, 0, 0, 0, 0, 10},
		ObservedAt: at, Mgmt: "192.0.2.1", Port: "GE1/0/1",
	}
	if _, err := s.Record(ctx, ledger.Manifest{Batch: "a", At: at}, []locate.Sighting{seen}, 0); err != nil {
		t.Fatal(err)
	}
	next := ledger.Manifest{Batch: "b", Previous: "a", At: at.Add(-time.Minute)}
	if _, err := s.Record(ctx, next, nil, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Records(ctx, next.Batch, "", ""); err != nil || got != nil {
		t.Fatalf("journal certified a future observation: %+v, %v", got, err)
	}
	// A repair at the earlier cutoff omits the future sample. Once the
	// clock catches up, it becomes visible without another refresh.
	if err := s.Restore(ctx, next, nil, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Records(ctx, next.Batch, "", ""); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("incorrect repaired history before the sample time: %+v, %v", got, err)
	}
	last := ledger.Manifest{Batch: "c", Previous: next.Batch, At: at}
	if _, err := s.Record(ctx, last, nil, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Records(ctx, last.Batch, "", ""); err != nil || got != nil {
		t.Fatalf("clock caught up but omitted observations were not replayed: %+v, %v", got, err)
	}
	var r locate.Record
	r.Observe(seen, "a")
	if err := s.Restore(ctx, last, []locate.Record{r}, 0); err != nil {
		t.Fatal(err)
	}
	after := ledger.Manifest{Batch: "d", Previous: last.Batch, At: at.Add(time.Minute)}
	if _, err := s.Record(ctx, after, nil, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Records(ctx, after.Batch, "", ""); err != nil || len(got) != 1 || got[0].Batch != "a" {
		t.Fatalf("repaired observation lost after clock catch-up: %+v, %v", got, err)
	}
}

func TestOutdatedJournalRequiresReplay(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	s, err := sightings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := ledger.Manifest{Batch: "a", At: time.Unix(1700000000, 0)}
	if _, err := s.Record(ctx, m, nil, 0); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sightings", "endpoints.json")
	for _, data := range []string{
		`{"batch":"a","records":[]}`,
		`{"batch":"a","revision":7,"records":[]}`,
		`{"batch":"a","revision":8,"records":[]}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		for _, batch := range []string{"a", ""} {
			if got, err := s.Records(ctx, batch, "", ""); err != nil || got != nil {
				t.Fatalf("outdated cursor accepted for %q: %v", batch, err)
			}
		}
		if err := s.Restore(ctx, m, nil, 0); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Records(ctx, "a", "", ""); err != nil || got == nil {
			t.Fatalf("could not replace outdated cursor: %v", err)
		}
	}
}

func TestFutureJournalCannotBeOverwritten(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	s, err := sightings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := ledger.Manifest{Batch: "a", At: time.Unix(1700000000, 0)}
	if _, err := s.Record(ctx, m, nil, 0); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sightings", "endpoints.json")
	data := fmt.Sprintf(`{"batch":"a","revision":%d,"records":[]}`, locate.EndpointRevision+1)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	next := ledger.Manifest{Batch: "b", Previous: "a", At: m.At.Add(time.Minute)}
	if _, err := s.Record(ctx, next, nil, 0); !errors.Is(err, ledger.ErrRebuildRequired) {
		t.Errorf("record: %v", err)
	}
	if err := s.Restore(ctx, next, nil, 0); !errors.Is(err, ledger.ErrRebuildRequired) {
		t.Errorf("restore: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != data {
		t.Fatalf("newer journal changed: %v", err)
	}
}
