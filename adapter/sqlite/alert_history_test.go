package sqlite_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/alert"
)

func TestAlertDecisionArchive(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "test.sqlite")
	store := sqlite.Alerts{Root: root}
	if log, err := store.Decisions(ctx, "absent"); err != nil || !log.At.IsZero() {
		t.Fatalf("missing store: %+v %v", log, err)
	}
	if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("query created a database: %v", err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	empty := alertRound("empty", at)
	empty.Issues = nil
	if _, err := store.Apply(ctx, empty); err != nil {
		t.Fatal(err)
	}
	if log, err := store.Decisions(ctx, "empty"); err != nil || log.Passive || !log.At.Equal(at) || len(log.Records) > 0 {
		t.Fatalf("empty batch: %+v %v", log, err)
	}
	r := alertRound("both", at.Add(time.Minute))
	r.Notify, r.TrackOnly = false, true
	if _, err := store.Apply(ctx, r); err != nil {
		t.Fatal(err)
	}
	if log, err := store.Decisions(ctx, r.Batch); err != nil || !log.Passive || len(log.Records) != 1 || len(log.Records[0].Proof) != 0 {
		t.Fatalf("passive: %+v %v", log, err)
	}
	r.Notify, r.TrackOnly = true, false
	r.At = r.At.Add(time.Second)
	r.Issues[0].Key = "live"
	if _, err := store.Apply(ctx, r); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		log, err := store.Decisions(ctx, r.Batch)
		if err != nil || log.Passive || !log.At.Equal(r.At) || len(log.Records) != 1 || log.Records[0].Key != "live" || log.Records[0].Disposition != alert.Notify {
			t.Fatalf("live: %+v %v", log, err)
		}
	}
	leases, err := store.Claim(ctx, r.At, 10)
	if err != nil || len(leases) != 1 || leases[0].Key != "live" {
		t.Fatalf("query changed reservations: %+v %v", leases, err)
	}
}
