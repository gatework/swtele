package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/netops/job"
)

func TestBoundedWatchSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		spec, err := job.ParseSpec("@every 2m", time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		var at []time.Time
		j := job.Job{Name: "watch", Spec: spec, Run: func(context.Context) (string, error) {
			at = append(at, time.Now())
			if len(at) == 2 {
				return "incomplete", errors.New("incomplete")
			}
			return "ok", nil
		}}
		s, err := job.NewScheduler([]job.Job{j}, job.Options{})
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		a := &app{env: Env{Stdout: &out}}
		if err := a.watchRounds(ctx, 3, j, s); err == nil || len(at) != 3 || !at[0].Equal(start) || at[2].Sub(at[0]) != 4*time.Minute {
			t.Fatalf("scheduled rounds %v, err %v", at, err)
		}
		stopped := make(chan error, 1)
		go func() { stopped <- a.watchRounds(ctx, 4, j, s) }()
		synctest.Wait()
		cancel()
		if err := <-stopped; !errors.Is(err, context.Canceled) || len(at) != 4 {
			t.Fatalf("waiting round after cancel: %v (%v)", err, at)
		}
	})
}

// Check the actual Run entry point in the absence of any SSH targets. The
// no-target failure is a real completed watch receipt and must remain visible.
func TestWatchReportsRoundFailures(t *testing.T) {
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"watch", "--no-settings", "--json", "--rounds", "1"}, Env{
		Home: t.TempDir(), Stdout: &out, Stderr: &diag, existingInventory: true,
	})
	var doc struct{ Result watchReport }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code == 0 || doc.Result.Rounds != 1 || doc.Result.Failed != 1 ||
		len(doc.Result.Receipts) != 1 || doc.Result.Receipts[0].Status != job.StatusFailed {
		t.Fatalf("round failure: code %d result %s stderr %s", code, out.Bytes(), diag.Bytes())
	}
}
