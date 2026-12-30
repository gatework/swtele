package sqlite_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/priority"
)

func alertRound(id string, at time.Time) alert.Round {
	return alert.Round{
		Batch: id, PublishedAt: at, At: at, Notify: true,
		Issues: []alert.Issue{{Key: "link", Device: "edge", Mgmt: "192.0.2.1", Port: "GE1/0/1", Rule: "link.down",
			Generation: "g1", Severity: assess.SeverityHigh, Priority: priority.P1, ObservedAt: at,
			Proof: json.RawMessage(`{"key":"local-proof"}`)}},
	}
}

func scopedMute(at time.Time) alert.Silence {
	return alert.Silence{
		Actor: "operator", Device: "edge", Rule: "link.down", Port: "GE1/0/1",
		Reason: "test maintenance", CreatedAt: at, Start: at, End: at.Add(time.Minute),
	}
}

func TestAlertReadsAndShadowNeverWrite(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, file := range []string{"legacy", "test.sqlite"} {
		root := filepath.Join(t.TempDir(), file)
		store := sqlite.Alerts{Root: root}
		s, err := store.Snapshot(ctx)
		if err != nil || len(s.Active) != 0 || len(s.Silences) != 0 {
			t.Fatalf("empty read: %+v, %v", s, err)
		}
		if got, err := store.ObservedLinks(ctx, "missing", true); err != nil || len(got) != 0 {
			t.Fatalf("links in empty store: %+v, %v", got, err)
		}
		r := alertRound("b1", time.Unix(1800000000, 0))
		r.Notify = false
		if got, err := store.Apply(ctx, r); err != nil || len(got) != 1 || got[0].Disposition != alert.Notify {
			t.Fatalf("shadow decision: %+v %v", got, err)
		}
		if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("read created %s: %v", file, err)
		}
	}
}

func TestAlertObservedLinksStayPinnedAfterRecovery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	for i, batch := range []string{"up", "down", "still-down", "restored"} {
		r := alertRound(batch, at.Add(time.Duration(i)*time.Minute))
		switch batch {
		case "up":
			r.Issues = nil
		case "restored":
			r.Resolved, r.Issues = []string{"link"}, nil
		default:
			r.Issues[0].Proof = json.RawMessage(fmt.Sprintf(`{"batch":%q}`, batch))
			other := r.Issues[0]
			other.Rule, other.Key = "flap.logged", "flap"
			r.Issues = append(r.Issues, other)
		}
		if _, err := store.Apply(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	shadow := alertRound("still-down", at.Add(2*time.Minute))
	shadow.TrackOnly, shadow.Notify, shadow.Issues[0].Key = true, false, "different"
	if _, err := store.Apply(ctx, shadow); err != nil {
		t.Fatal(err)
	}
	for _, batch := range []string{"missing", "up", "restored"} {
		if rows, err := store.ObservedLinks(ctx, batch, false); err != nil || len(rows) != 0 {
			t.Fatalf("unexpected links in %s: %v %v", batch, rows, err)
		}
	}
	for i, batch := range []string{"down", "still-down"} {
		rows, err := store.ObservedLinks(ctx, batch, false)
		if err != nil || len(rows) != 1 || rows["link"].Occurrences != i+1 || string(rows["link"].Proof) != fmt.Sprintf(`{"batch":%q}`, batch) {
			t.Fatalf("pinned batch %s lost its original link proof: %v %v", batch, rows, err)
		}
	}
	if rows, err := store.ObservedLinks(ctx, "still-down", true); err != nil || len(rows) != 1 || rows["different"].State != alert.New {
		t.Fatalf("passive and live batches mixed: %v %v", rows, err)
	}
}

func TestAlertsReplayRestartAndDelivery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "test.sqlite")
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: root}
	first := alertRound("first", at)
	for range 2 {
		got, err := store.Apply(ctx, first)
		if err != nil || len(got) != 1 || got[0].State != alert.New || got[0].Disposition != alert.Notify {
			t.Fatalf("decision on replay: %+v %v", got, err)
		}
	}
	store = sqlite.Alerts{Root: root}
	s, err := store.Snapshot(ctx)
	if err != nil || len(s.Active) != 1 || s.Active["link"].Occurrences != 1 || !bytes.Equal(first.Issues[0].Proof, s.Active["link"].Proof) {
		t.Fatalf("restart changed state or lost comparison proof: %v %v", s, err)
	}
	if raw, err := json.Marshal(s.Active); err != nil || bytes.Contains(raw, []byte("local-proof")) {
		t.Fatalf("leaked private proof: %v", err)
	}
	send, err := store.Claim(ctx, at, 1)
	if err != nil || len(send) != 1 || send[0].Token == "" || len(send[0].Proof) > 0 {
		t.Fatalf("claim: %v %v", send, err)
	}
	if pending, err := store.Claim(ctx, at, 1); err != nil || len(pending) != 0 {
		t.Fatalf("lease ignored: %v %v", pending, err)
	}
	again, err := store.Claim(ctx, at.Add(6*time.Minute), 1)
	if err != nil || len(again) != 1 || again[0].ID != send[0].ID || again[0].Token == send[0].Token {
		t.Fatalf("retry lost id or lease: %v %v", again, err)
	}
	if err := store.Finish(ctx, send, true); err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(ctx, again, false); err != nil {
		t.Fatal(err)
	}
	retry, err := store.Claim(ctx, at.Add(7*time.Minute), 5)
	if err != nil || len(retry) != 1 || retry[0].ID != send[0].ID {
		t.Fatalf("failed delivery not retried: %v %v", retry, err)
	}
	if err := store.Finish(ctx, retry, true); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.Claim(ctx, at.Add(time.Hour), 1); err != nil || len(pending) != 0 {
		t.Fatalf("sent twice: %v %v", pending, err)
	}
	recoverAt := at.Add(time.Minute * 8)
	if _, err := store.Apply(ctx, alert.Round{Batch: "recovered", At: recoverAt, Resolved: []string{"link"}, Notify: true}); err != nil {
		t.Fatal(err)
	}
	done, err := store.Claim(ctx, recoverAt, 1)
	if err != nil || len(done) != 1 || done[0].State != alert.Resolved {
		t.Fatalf("recovery: %v %v", done, err)
	}
	if _, err := store.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(ctx, alertRound("stale", at)); !errors.Is(err, alert.ErrInvalid) {
		t.Fatalf("accepted reversed time: %v", err)
	}
	s, err = store.Snapshot(ctx)
	if err != nil || len(s.Active) != 0 {
		t.Fatalf("old batch reopened a recovered incident: %v %v", s, err)
	}
}

func TestAlertSilenceAuditAndRecovery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	m, err := store.Add(ctx, scopedMute(at))
	if err != nil || m.ID == "" {
		t.Fatalf("add: %v %v", m, err)
	}
	r := alertRound("b1", at)
	for range 2 {
		got, err := store.Apply(ctx, r)
		if err != nil || len(got) != 1 || got[0].SilenceID != m.ID || got[0].Disposition != alert.Silenced {
			t.Fatalf("suppression: %v %v", got, err)
		}
	}
	if pending, err := store.Claim(ctx, at, 1); err != nil || len(pending) != 0 {
		t.Fatalf("sent while muted: %v %v", pending, err)
	}
	if err := store.Cancel(ctx, m.ID, "admin", "complete", at.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := store.Cancel(ctx, m.ID, "other", "duplicate", at.Add(10*time.Second)); err == nil {
		t.Fatal("replaced original cancellation")
	}
	s, err := store.Snapshot(ctx)
	if err != nil || len(s.Silences) != 1 {
		t.Fatal("lost silence record", err)
	}
	x := s.Silences[0]
	if x.Hits != 1 || x.Reason != m.Reason || x.CanceledBy != "admin" || x.CancelReason != "complete" || x.Actor != m.Actor || x.Active(at.Add(6*time.Second)) {
		t.Fatalf("broken audit: %+v", x)
	}
	hits, err := store.Hits(ctx, m.ID)
	if err != nil || len(hits) != 1 || hits[0].Batch != "b1" || hits[0].Key != "link" || !hits[0].At.Equal(at) {
		t.Fatalf("hits: %v %v", hits, err)
	}
	r = alertRound("b2", at.Add(20*time.Second))
	if got, err := store.Apply(ctx, r); err != nil || len(got) != 1 || got[0].Disposition != alert.Notify {
		t.Fatalf("cancellation: %v %v", got, err)
	}
}

func TestAlertRetriesRespectNewSilence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	if _, err := store.Apply(ctx, alertRound("b1", at)); err != nil {
		t.Fatal(err)
	}
	m, err := store.Add(ctx, scopedMute(at.Add(5*time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := store.Claim(ctx, m.Start, 1); err != nil || len(d) > 0 {
		t.Fatalf("sent muted retry: %v %v", d, err)
	}
	if d, err := store.Claim(ctx, m.End, 1); err != nil || len(d) > 0 {
		t.Fatalf("flushed stale retry on expiry: %v %v", d, err)
	}
	if got, err := store.Apply(ctx, alertRound("b2", m.End)); err != nil || len(got) != 1 || got[0].Disposition != alert.Notify {
		t.Fatalf("fresh post-maintenance observation suppressed: %v %v", got, err)
	}
}

func TestAlertRoundConcurrency(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := sqlite.Alerts{Root: t.TempDir()}
	at := time.Unix(1800000000, 0).UTC()
	r := alertRound("shared", at)
	const n = 5
	var wg sync.WaitGroup
	results := make(chan int, n)
	for i := range n {
		wg.Go(func() {
			if _, err := store.Apply(ctx, r); err != nil {
				t.Errorf("writer %d: %v", i, err)
				return
			}
			d, err := store.Claim(ctx, at, 1)
			if err != nil {
				t.Errorf("lease %d: %v", i, err)
				return
			}
			results <- len(d)
		})
	}
	wg.Wait()
	close(results)
	total := 0
	for count := range results {
		total += count
	}
	if total != 1 {
		t.Fatalf("delivery reserved %d times", total)
	}
	for i := range n {
		if _, err := store.Apply(ctx, alertRound(fmt.Sprintf("test-%d", i), at)); err != nil {
			t.Fatal(err)
		}
	}
	s, err := store.Snapshot(ctx)
	if err != nil || s.Active["link"].Occurrences != 1 {
		t.Fatalf("duplicate samples counted: %+v %v", s, err)
	}
}

func TestAlertShadowIsolation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	store := sqlite.Alerts{Root: filepath.Join(dir, "one.sqlite")}
	other := sqlite.Alerts{Root: filepath.Join(dir, "two.sqlite")}
	at := time.Unix(1800000000, 0).UTC()
	m, err := store.Add(ctx, scopedMute(at))
	if err != nil {
		t.Fatal(err)
	}
	r := alertRound("test", at)
	r.TrackOnly, r.Notify = true, false
	open := r.Issues[0]
	open.Key, open.Port = "extra", "GE1/0/2"
	r.Issues = append(r.Issues, open)
	for range 2 {
		if got, err := store.Apply(ctx, r); err != nil || len(got) != 2 || got[0].Disposition != alert.Notify || got[1].Disposition != alert.Silenced {
			t.Fatalf("passive: %v %v", got, err)
		}
	}
	hits, err := store.Hits(ctx, m.ID)
	if err != nil || len(hits) != 1 || !hits[0].Passive {
		t.Fatalf("passive hits: %v %v", hits, err)
	}
	if pending, err := store.Claim(ctx, at, 1); err != nil || len(pending) > 0 {
		t.Fatalf("passive enqueued: %v %v", pending, err)
	}
	if s, err := store.Snapshot(ctx); err != nil || len(s.Active) > 0 || len(s.Silences) != 1 {
		t.Fatal("passive mutated live", err)
	}
	if s, err := store.Passive(ctx); err != nil || len(s.Active) != 2 || len(s.Silences) != 1 {
		t.Fatal("passive lost", err)
	}
	r.TrackOnly, r.Notify = false, true
	if got, err := store.Apply(ctx, r); err != nil || len(got) != 2 || got[0].State != alert.New {
		t.Fatalf("live replayed shadow: %v %v", got, err)
	}
	if pending, err := store.Claim(ctx, at, 10); err != nil || len(pending) != 1 || pending[0].Key != "extra" {
		t.Fatalf("shadow interfered: %v %v", pending, err)
	}
	if s, err := other.Snapshot(ctx); err != nil || len(s.Active) > 0 || len(s.Silences) > 0 {
		t.Fatal("cross environment leak", err)
	}
	if got, err := other.Apply(ctx, r); err != nil || len(got) != 2 || got[1].Disposition != alert.Notify {
		t.Fatalf("cross environment suppression: %v %v", got, err)
	}
}

func TestAlertUnrelatedSQLiteAndCanceledTransaction(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	db, err := sqlite.OpenWriter(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "CREATE TABLE other_domain(v TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	store := sqlite.Alerts{Root: root}
	readProtected(t, root, func() {
		if s, err := store.Snapshot(ctx); err != nil || len(s.Active) > 0 {
			t.Fatal("read attempted to create schema", err)
		}
	})
	at := time.Unix(1800000000, 0).UTC()
	r := alertRound("b", at)
	bad := r.Issues[0]
	bad.Key = "z"
	bad.ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	r.Issues = append(r.Issues, bad)
	if _, err := store.Apply(ctx, r); err == nil {
		t.Fatal("invalid observation committed")
	}
	if s, err := store.Snapshot(ctx); err != nil || len(s.Active) > 0 {
		t.Fatalf("partial transaction persisted: %+v %v", s, err)
	}
	r.Issues = r.Issues[:1]
	if got, err := store.Apply(ctx, r); err != nil || len(got) != 1 || got[0].State != alert.New {
		t.Fatalf("retry: %v %v", got, err)
	}
}
