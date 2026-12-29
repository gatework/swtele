package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/job"

	"github.com/gatework/swtele"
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
		collectorErr := errors.New("private-collector-detail")
		var at []time.Time
		j := job.Job{Name: "watch", Spec: spec, Run: func(context.Context) (string, error) {
			at = append(at, time.Now())
			if len(at) == 2 {
				return "incomplete", collectorErr
			}
			return "ok", nil
		}}
		var out bytes.Buffer
		a := &app{env: Env{Stdout: &out}}
		run := func(rounds int) error {
			return a.scheduleWatch(ctx, j, job.Options{}, ncli.CheckedWriter(io.Discard), false, rounds)
		}
		if err := run(3); !errors.Is(err, collectorErr) || strings.Contains(err.Error(), collectorErr.Error()) ||
			len(at) != 3 || !at[0].Equal(start) || at[2].Sub(at[0]) != 4*time.Minute {
			t.Fatalf("scheduled rounds %v, err %v", at, err)
		}
		stopped := make(chan error, 1)
		go func() { stopped <- run(4) }()
		synctest.Wait()
		cancel()
		if err := <-stopped; !errors.Is(err, context.Canceled) || len(at) != 4 {
			t.Fatalf("waiting round after cancel: %v (%v)", err, at)
		}
	})
}

func TestWatchFinalCancellationAfterFailedRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		spec, err := job.Every(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		j := job.Job{Name: "watch", Spec: spec, Run: func(ctx context.Context) (string, error) {
			count++
			if count == 1 {
				return "failed", errors.New("failed")
			}
			cancel()
			return "interrupted", ctx.Err()
		}}
		var out bytes.Buffer
		a := &app{env: Env{Stdout: &out}}
		err = a.scheduleWatch(ctx, j, job.Options{}, ncli.CheckedWriter(io.Discard), false, 2)
		if !errors.Is(err, context.Canceled) || !bytes.Contains(out.Bytes(), []byte("cancelled")) {
			t.Fatalf("last round must preserve cancellation: %v, %s", err, &out)
		}
	})
}

// Check the actual Run entry point in the absence of any SSH targets. The
// no-target failure is a real completed watch receipt and must remain visible.
func TestWatchReportsRoundFailures(t *testing.T) {
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"watch", "--all", "--no-settings", "--json", "--rounds", "1"}, Env{
		Home: t.TempDir(), Stdout: &out, Stderr: &diag, existingInventory: true,
	})
	var doc struct{ Result watchReport }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code == 0 || doc.Result.Rounds != 1 || doc.Result.Failed != 1 ||
		len(doc.Result.Receipts) != 1 || doc.Result.Receipts[0].Status != job.StatusFailed {
		t.Fatalf("round failure: code %d result %s stderr %s", code, out.Bytes(), diag.Bytes())
	}
}

func TestCancelledWatchPreservesCompletedReceipts(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	spec, err := job.ParseSpec("@every 2m", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	j := job.Job{Name: "watch", Spec: spec, Run: func(context.Context) (string, error) {
		cancel()
		return "finished", nil
	}}
	var out bytes.Buffer
	a := &app{json: true}
	cmd := &cobra.Command{Use: "watch", SilenceUsage: true, SilenceErrors: true}
	a.invocation = ncli.Configure(cmd)
	cmd.SetOut(&out)
	if err := cmd.Args(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.scheduleWatch(ctx, j, job.Options{}, ncli.CheckedWriter(io.Discard), false, 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait: %v", err)
	}
	var doc struct{ Result watchReport }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	receipts := doc.Result.Receipts
	if doc.Result.Rounds != 1 || len(receipts) != 1 || receipts[0].Summary != "finished" {
		t.Fatalf("cancelled watch lost receipts: %s", &out)
	}
}

func TestDefaultWatchPeriod(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind string
		dims []evidence.Dimension
		want time.Duration
	}{
		{"running-config", nil, 48 * time.Hour},
		{"both", nil, 2 * time.Hour},
		{"runtime", nil, 2 * time.Hour},
		{"runtime", []evidence.Dimension{swtele.DimCPU}, 30 * time.Minute},
		{"runtime", []evidence.Dimension{swtele.DimInterfaces}, 2 * time.Hour},
		{"runtime", []evidence.Dimension{swtele.DimInterfaces, swtele.DimCPU}, 30 * time.Minute},
	} {
		if got := watchPeriod(tc.kind, tc.dims); got != tc.want {
			t.Errorf("watch %s %v: got %s, want %s", tc.kind, tc.dims, got, tc.want)
		}
	}
}
