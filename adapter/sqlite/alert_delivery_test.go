package sqlite_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/priority"
)

func TestAlertOfflineRetryRespectsCompletedMaintenance(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	if _, err := store.Apply(ctx, alertRound("b1", at)); err != nil {
		t.Fatal(err)
	}
	pending, err := store.Claim(ctx, at, 1)
	if err != nil || len(pending) != 1 {
		t.Fatal("failed to lease alert", err)
	}
	if err := store.Finish(ctx, pending, false); err != nil {
		t.Fatal(err)
	}
	m, err := store.Add(ctx, scopedMute(at.Add(time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	now := m.End.Add(time.Hour)
	if d, err := store.Claim(ctx, now, 1); err != nil || len(d) > 0 {
		t.Fatalf("old retry crossed quiet period: %v %v", d, err)
	}
	if hits, err := store.Hits(ctx, m.ID); err != nil || len(hits) != 1 || hits[0].Batch != "b1" || !hits[0].At.Equal(now) {
		t.Fatalf("suppressed retry missing from audit: %v %v", hits, err)
	}
	x, err := store.Snapshot(ctx)
	if err != nil || len(x.Silences) != 1 || x.Silences[0].Hits != 1 || !x.Active["link"].PendingFresh {
		t.Fatalf("failed to record suppressed retry: %v %v", x, err)
	}
}

func TestAlertEmergencyDeliveryAndSuppression(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	first := alertRound("a", at)
	if _, err := store.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	prior, err := store.Claim(ctx, at, 1)
	if err != nil || len(prior) != 1 {
		t.Fatal("prior incident", err)
	}
	if err := store.Finish(ctx, prior, false); err != nil {
		t.Fatal(err)
	}
	r := alertRound("b", at.Add(time.Minute))
	main := r.Issues[0]
	main.Key, main.Priority, main.Primary, main.Group, main.Rule = "root", priority.P0, true, "aggregate-1", "lag.down"
	child := r.Issues[0]
	child.Key, child.Group = "child", "aggregate-1"
	r.Issues = append(r.Issues, main, child)
	if _, err := store.Apply(ctx, r); err != nil {
		t.Fatal(err)
	}
	now := at.Add(2 * time.Minute)
	urgent, err := store.Claim(ctx, now, 1)
	if err != nil || len(urgent) != 1 || urgent[0].Key != "root" || urgent[0].Count != 2 {
		t.Fatalf("emergency lost behind retry: %v %v", urgent, err)
	}
	if err := store.Finish(ctx, urgent, true); err != nil {
		t.Fatal(err)
	}
	next, err := store.Claim(ctx, now, 10)
	if err != nil || len(next) != 1 || next[0].ID != prior[0].ID {
		t.Fatalf("inhibited child leaked or existing retry lost: %v %v", next, err)
	}
}

func TestAlertRoutesAcknowledgeIndependently(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	r := alertRound("split", at)
	r.Routes = []string{"file", "webhook"}
	if _, err := store.Apply(ctx, r); err != nil {
		t.Fatal(err)
	}
	both, err := store.Claim(ctx, at, 10)
	if err != nil || len(both) != 2 || both[0].Route != "file" || both[1].Route != "webhook" || both[0].ID != both[1].ID || both[0].Token == both[1].Token {
		t.Fatalf("messages did not share a stable ID with independent leases: %v %v", both, err)
	}
	if err := store.Finish(ctx, both[:1], true); err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(ctx, both[1:], false); err != nil {
		t.Fatal(err)
	}
	retry, err := store.Claim(ctx, at.Add(time.Second), 10)
	if err != nil || len(retry) != 1 || retry[0].Route != "webhook" || retry[0].ID != both[1].ID {
		t.Fatalf("successful route retried or failed route lost: %v %v", retry, err)
	}
}

func TestAlertFailedRoutesDoNotStarveHealthyPages(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	r := alertRound("multi", at)
	r.Routes = []string{"webhook", "removed", "file"}
	for i := range 4 {
		x := r.Issues[0]
		x.Key = fmt.Sprintf("port-%d", i)
		r.Issues = append(r.Issues, x)
	}
	r.Issues[1].Priority = priority.P0
	if _, err := store.Apply(ctx, r); err != nil {
		t.Fatal(err)
	}
	first, err := store.Claim(ctx, at, 2)
	if err != nil || len(first) != 2 || first[0].Route != "webhook" || first[1].Route != "removed" {
		t.Fatalf("unexpected first page: %v %v", first, err)
	}
	if err := store.Finish(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, want := range []int{2, 2, 1, 0} {
		page, err := store.ClaimExcept(ctx, at, 2, []string{"webhook", "removed"})
		if err != nil || len(page) != want {
			t.Fatalf("healthy route page: got %d, want %d: %v", len(page), want, err)
		}
		for _, item := range page {
			if item.Route != "file" || seen[item.ID] || len(seen) == 0 && item.ID != first[0].ID {
				t.Fatalf("wrong route, duplicate or missed P0: %+v", item)
			}
			seen[item.ID] = true
		}
		if err := store.Finish(ctx, page, true); err != nil {
			t.Fatal(err)
		}
	}
	retry, err := store.Claim(ctx, at, 20)
	if err != nil || len(retry) != 2*len(seen) {
		t.Fatalf("next cycle lost retries: %d %v", len(retry), err)
	}
	for _, d := range retry {
		if !seen[d.ID] || d.Route == "file" {
			t.Fatalf("unexpected replay: %+v", d)
		}
	}
}

func TestAlertSilenceHitsDeduplicatedAcrossModesAndRoutes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	r := alertRound("split", at)
	r.Routes = []string{"file", "webhook"}
	if _, err := store.Apply(ctx, r); err != nil {
		t.Fatal(err)
	}
	mute, err := store.Add(ctx, scopedMute(at))
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.Claim(ctx, at, 10)
	if err != nil || len(d) != 0 {
		t.Fatalf("muted messages: %v %v", d, err)
	}
	r.Notify, r.TrackOnly = false, true
	if _, err := store.Apply(ctx, r); err != nil {
		t.Fatal(err)
	}
	s, err := store.Snapshot(ctx)
	if err != nil || len(s.Silences) != 1 || s.Silences[0].Hits != 1 {
		t.Fatalf("duplicate hits across routes: %+v %v", s, err)
	}
	hits, err := store.Hits(ctx, mute.ID)
	if err != nil || len(hits) != 1 || hits[0].Key != "link" || hits[0].Passive {
		t.Fatalf("hit audit: %v %v", hits, err)
	}
}

func TestAlertFreshObservationBeforeRetryAfterOfflineMaintenance(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	for _, level := range []priority.Level{priority.P0, priority.P1, priority.P2} {
		t.Run(string(level), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			store := sqlite.Alerts{Root: t.TempDir()}
			first := alertRound("before", at)
			first.Issues[0].Priority = level
			if _, err := store.Apply(ctx, first); err != nil {
				t.Fatal(err)
			}
			send, err := store.Claim(ctx, at, 1)
			if err != nil || len(send) != 1 {
				t.Fatal("expected original notification", err)
			}
			if err := store.Finish(ctx, send, false); err != nil {
				t.Fatal(err)
			}
			m, err := store.Add(ctx, scopedMute(at.Add(time.Second)))
			if err != nil {
				t.Fatal(err)
			}
			// Watch evaluates the new observation before draining older retries.
			fresh := alertRound("after", m.End)
			fresh.Issues[0].Priority = level
			if _, err := store.Apply(ctx, fresh); err != nil {
				t.Fatal(err)
			}
			got, err := store.Claim(ctx, m.End, 10)
			if err != nil || len(got) != 1 || got[0].Batch != fresh.Batch || got[0].ID == send[0].ID {
				t.Fatalf("expected only post-maintenance notification: %+v %v", got, err)
			}
			view, err := store.Snapshot(ctx)
			if err != nil || view.Active["link"].PendingFresh || view.Active["link"].SilenceID != "" {
				t.Fatalf("older retry corrupted active state: %+v %v", view.Active["link"], err)
			}
			next := alertRound("later", m.End.Add(time.Second))
			next.Issues[0].Priority = level
			rows, err := store.Apply(ctx, next)
			if err != nil || len(rows) != 1 || rows[0].Disposition != alert.Repeat {
				t.Fatalf("post-maintenance reminder clock ignored: %+v %v", rows, err)
			}
		})
	}
}

func TestAlertDelayedObservationAuditAndEscalation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	m, err := store.Add(ctx, scopedMute(at))
	if err != nil {
		t.Fatal(err)
	}
	late := alertRound("delayed", m.End)
	late.Issues[0].ObservedAt = at
	other := late.Issues[0]
	other.Key, other.Port, other.Priority = "independent", "GE1/0/2", priority.P0
	late.Issues = append(late.Issues, other)
	if _, err := store.Apply(ctx, late); err != nil {
		t.Fatal(err)
	}
	ready, err := store.Claim(ctx, m.End, 10)
	if err != nil || len(ready) != 1 || ready[0].Key != other.Key {
		t.Fatalf("expected only independent P0: %+v %v", ready, err)
	}
	if err := store.Finish(ctx, ready, true); err != nil {
		t.Fatal(err)
	}
	up := alertRound("upgrade", m.End.Add(time.Minute))
	up.Issues[0].ObservedAt, up.Issues[0].Priority = at, priority.P0
	if _, err := store.Apply(ctx, up); err != nil {
		t.Fatal(err)
	}
	ready, err = store.Claim(ctx, up.At, 10)
	if err != nil || len(ready) != 1 || ready[0].State != alert.Escalated || ready[0].Key != "link" {
		t.Fatalf("escalation lost after delayed sample: %+v %v", ready, err)
	}
	hits, err := store.Hits(ctx, m.ID)
	if err != nil || len(hits) != 1 || hits[0].Batch != late.Batch || hits[0].Key != "link" {
		t.Fatalf("incorrect quiet window audit: %+v %v", hits, err)
	}
}

func TestAlertDowngradeReplacesOnlyOutstandingEmergency(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1800000000, 0).UTC()
	store := sqlite.Alerts{Root: t.TempDir()}
	initial := alertRound("urgent", at)
	initial.Issues[0].Priority = priority.P0
	initial.Routes = []string{"file", "webhook"}
	if _, err := store.Apply(ctx, initial); err != nil {
		t.Fatal(err)
	}
	send, err := store.Claim(ctx, at, 10)
	if err != nil || len(send) != 2 {
		t.Fatalf("expected both routes: %v %v", send, err)
	}
	if err := store.Finish(ctx, send[:1], true); err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(ctx, send[1:], false); err != nil {
		t.Fatal(err)
	}
	fresh := alertRound("reduced", at.Add(time.Minute))
	fresh.Routes = initial.Routes
	if _, err := store.Apply(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	got, err := store.Claim(ctx, fresh.At, 10)
	if err != nil || len(got) != 1 || got[0].Route != send[1].Route || got[0].Priority != priority.P1 || got[0].Batch != fresh.Batch || got[0].ID == send[1].ID {
		t.Fatalf("stale emergency or duplicate delivery: %+v %v", got, err)
	}
	if err := store.Finish(ctx, got, false); err != nil {
		t.Fatal(err)
	}
	retry, err := store.Claim(ctx, fresh.At.Add(time.Second), 10)
	if err != nil || len(retry) != 1 || retry[0].ID != got[0].ID {
		t.Fatalf("replacement not retryable: %+v %v", retry, err)
	}
}

func TestAlertDowngradeDoesNotReviveRetiredOrInhibitedAttempts(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	for _, tc := range []struct {
		name  string
		level priority.Level
		want  string
	}{
		{"recorded", priority.P3, alert.Recorded},
		{"inhibited", priority.P1, alert.Inhibited},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			store := sqlite.Alerts{Root: t.TempDir()}
			initial := alertRound("urgent", at)
			initial.Issues[0].Priority = priority.P0
			if _, err := store.Apply(ctx, initial); err != nil {
				t.Fatal(err)
			}
			fresh := alertRound("reduced", at.Add(time.Minute))
			fresh.Issues[0].Priority = tc.level
			if tc.want == alert.Inhibited {
				fresh.Issues[0].Group = "lag"
				root := initial.Issues[0]
				root.Key, root.Group, root.Primary = "root", "lag", true
				fresh.Issues = append(fresh.Issues, root)
			}
			got, err := store.Apply(ctx, fresh)
			if err != nil || len(got) != len(fresh.Issues) || got[len(got)-1].Disposition != tc.want {
				t.Fatalf("unexpected disposition: %v %v", got, err)
			}
			messages, err := store.Claim(ctx, fresh.At, 10)
			if err != nil || len(messages) != len(got)-1 || len(messages) != 0 && messages[0].Key != "root" {
				t.Fatalf("retired attempt still queued: %v %v", messages, err)
			}
		})
	}
}
