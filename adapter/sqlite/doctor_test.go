package sqlite_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/priority"
)

func TestDoctorReadOnly(t *testing.T) {
	t.Parallel()
	ctx, now := t.Context(), time.Unix(1800000000, 0)
	path := filepath.Join(t.TempDir(), "test.sqlite")
	cutoff := now.Add(-24 * time.Hour)
	if stats, err := sqlite.InspectAlerts(ctx, path, now, cutoff, nil); err != nil || stats.DatabaseBytes != 0 || stats.Last != nil || stats.Retention == nil {
		t.Fatal(stats, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("doctor created store: %v", err)
	}
	store := sqlite.Alerts{Root: path}
	if _, err := store.Add(ctx, scopedMute(now)); err != nil {
		t.Fatal(err)
	}
	round := alertRound("test", now)
	round.Routes = []string{"private-one", "private-two"}
	original := round.Issues[0]
	for _, key := range []string{"a", "b", "c"} {
		x := original
		x.Rule, x.Key, x.Priority = "counters.error_growth", key, priority.P2
		round.Issues = append(round.Issues, x)
	}
	// A single silence hit survives the passive to active switch.
	round.TrackOnly, round.Notify = true, false
	if _, err := store.Apply(ctx, round); err != nil {
		t.Fatal(err)
	}
	round.TrackOnly, round.Notify = false, true
	if _, err := store.Apply(ctx, round); err != nil {
		t.Fatal(err)
	}
	attempt, err := store.Claim(ctx, now, 2)
	if err != nil || len(attempt) != 2 {
		t.Fatal(attempt, err)
	}
	if err := store.Finish(ctx, attempt[:1], false); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := sqlite.InspectAlerts(ctx, path, now, cutoff, nil)
	if err != nil || stats.InFlight != 1 || stats.Pending != 2 || stats.Failed != 1 || stats.Expired != 0 || stats.DatabaseBytes <= 0 {
		t.Fatal(stats, err)
	}
	if w := stats.Last; w == nil || w.Passive || w.Raw != 4 || w.SilenceHits != 1 || w.Grouped != 2 || w.Independent != 2 || w.FoldFraction != 0.5 {
		t.Fatalf("watch stats: %+v", w)
	}
	if p := stats.Retention; p == nil || p.Rounds != 2 || p.Silences != 1 || p.Hits != 1 || p.AuditBytes <= 0 || p.DecisionBytes <= 0 || p.ActiveBytes <= 0 || p.OutboxBytes <= 0 {
		t.Fatalf("audit stats: %+v", p)
	}
	raw, err := json.Marshal(stats)
	if err != nil || bytes.Contains(raw, []byte("private")) || bytes.Contains(raw, []byte("maintenance")) {
		t.Fatalf("exposed private fields: %s (%v)", raw, err)
	}
	stats, err = sqlite.InspectAlerts(ctx, path, now.Add(time.Hour), time.Time{}, nil)
	if err != nil || stats.Retention != nil || stats.InFlight != 0 || stats.Failed != 1 || stats.Expired != 1 {
		t.Fatal(stats, err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("database changed on inspection: %v", err)
	}
}

func TestDoctorPreservesReferences(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), time.Unix(1800000000, 0)
	store := sqlite.Alerts{Root: t.TempDir()}
	for i, batch := range []string{"retained", "history", "proof", "audit", "pending", "active", "head"} {
		round := alertRound(batch, at.Add(time.Duration(i)*time.Hour))
		round.Notify, round.TrackOnly = false, true
		issue := &round.Issues[0]
		issue.Key, issue.Rule = batch, "health.cpu"
		switch batch {
		case "proof":
			issue.Rule = string(priority.LinkDown)
		case "audit":
			issue.Rule = "link.down"
			if _, err := store.Add(ctx, scopedMute(round.At)); err != nil {
				t.Fatal(err)
			}
		case "pending":
			round.Notify, round.TrackOnly = true, false
		case "head":
			round.Resolved = []string{"retained", "history", "proof", "audit"}
			round.Issues = nil
		}
		if _, err := store.Apply(ctx, round); err != nil {
			t.Fatal(err)
		}
	}
	now := at.Add(48 * time.Hour)
	stats, err := sqlite.InspectAlerts(ctx, store.Root, now, at.Add(24*time.Hour), []string{"retained"})
	if err != nil {
		t.Fatal(err)
	}
	if w := stats.Last; w == nil || !w.Passive || w.Batch != "head" || w.Raw != 0 || w.Resolved != 4 {
		t.Fatalf("incorrect watch summary %+v", w)
	}
	if p := stats.Retention; p == nil || p.Rounds != 7 || p.Older != 7 || p.Protected != 6 || p.HistoricalBytes <= 0 || p.ProofBytes <= 0 {
		t.Fatalf("unexpected preview %+v", p)
	}
	db, err := sqlite.OpenWriter(ctx, store.Root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqlite.NewHistory(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO hist_batch(batch,at,detail,digest) VALUES('history',?,0,'fixture')", at.UnixNano()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	stats, err = sqlite.InspectAlerts(ctx, store.Root, now, at.Add(24*time.Hour), []string{"retained"})
	if err != nil || stats.Retention.Protected != 7 || stats.Retention.HistoricalBytes != 0 {
		t.Fatalf("missed retained checkpoint %+v, %v", stats.Retention, err)
	}
}
