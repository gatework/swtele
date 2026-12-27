package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/netops/v2/assess"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/runs"

	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/locate"
)

func TestWatchRejectsUnreachableSchedule(t *testing.T) {
	t.Parallel()
	var diag bytes.Buffer
	code := Run(t.Context(), []string{"watch", "--all", "--no-settings", "--every", "0 0 31 2 *"}, Env{
		Home: t.TempDir(), Stdout: io.Discard, Stderr: &diag,
	})
	if code != ExitUsage || !strings.Contains(diag.String(), "没有下一次") {
		t.Fatalf("impossible schedule must fail before starting: exit %d, %s", code, &diag)
	}
}

type closedOutput struct{}

func (closedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWatchStopsOnStartupWriteError(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: closedOutput{}, Stderr: io.Discard}}
	cmd := selectable(a.watchCmd())
	cmd.SetContext(ctx)
	if err := cmd.Flags().Set("all", "true"); err != nil {
		t.Fatal(err)
	}
	if err := a.runWatch(cmd, nil, "@every 4h", false, 0); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("watch must stop on the first output failure: %v", err)
	}
}

func TestWatchCancellationPreservesCommitAndWriteFailures(t *testing.T) {
	t.Parallel()
	a := &app{env: Env{Stdout: closedOutput{}}}
	cause := &workflow.BatchCommittedError{Batch: "published", Err: context.Canceled}
	err := a.writeWatchResult(job.Run{Status: job.StatusCancelled}, cause)
	if !errors.Is(err, cause) || !errors.Is(err, context.Canceled) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected batch, interruption and output errors: %v", err)
	}
}

func TestWatchStopsSchedulingWhenLogCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
		defer cancel()
		spec, err := job.Every(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		j := job.Job{Name: "watch", Spec: spec, Run: func(context.Context) (string, error) {
			count++
			return "finished", nil
		}}
		a := &app{env: Env{Stdout: io.Discard}}
		err = a.scheduleWatch(ctx, j, job.Options{}, ncli.CheckedWriter(closedOutput{}), false, 0)
		if !errors.Is(err, io.ErrClosedPipe) || errors.Is(err, context.Canceled) || count != 1 {
			t.Fatalf("closed diagnostic stream: %v, rounds %d", err, count)
		}
	})
}

func TestWatchReportsHistoryFailureAfterPublication(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"--once", "--rounds=1"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: &diag}}
			r, err := a.load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			r.App.Collector = refreshInputs(t, time.Now().Add(-time.Hour))
			dir := filepath.Join(r.Data, "runs", "runs")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, store.Name("swtele.watch")+".json")
			const broken = "private-history-detail"
			if err := os.WriteFile(file, []byte(broken), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := a.root()
			a.invocation = ncli.Configure(cmd)
			cmd.SetArgs([]string{"watch", "--all", mode, "--json"})
			cmd.SetOut(&out)
			cmd.SetErr(&diag)
			err = cmd.ExecuteContext(t.Context())
			batch, readErr := r.App.Ledgers.Latest(t.Context())
			if readErr != nil || batch == "" || !strings.Contains(out.String(), batch) {
				t.Fatalf("lost published batch %q: %v, %s", batch, readErr, &out)
			}
			if !slices.Contains(failure.Classify(err), failure.CodeStorage) || !strings.Contains(out.String(), `"failed"`) ||
				!strings.Contains(out.String(), `"storage_failed"`) || strings.Contains(out.String(), `"succeeded"`) {
				t.Fatalf("history failure lost: %v, %s, %s", err, &out, &diag)
			}
			data, readErr := os.ReadFile(file)
			if readErr != nil || string(data) != broken || strings.Contains(out.String()+diag.String(), broken) {
				t.Fatalf("damaged history overwritten or exposed: %v, %s, %s", readErr, &out, &diag)
			}
		})
	}
}

type interruptedWatchHistory struct {
	job.History
	writes int
}

func (h *interruptedWatchHistory) Record(context.Context, job.Run) error {
	h.writes++
	if h.writes == 1 {
		return errors.New("private-history-detail")
	}
	return nil
}

func TestWatchStopsWhenSchedulerWarningFails(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		rounds int
	}{{"scheduled", 0}, {"bounded", 3}} {
		t.Run(tc.mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
				defer cancel()
				spec, err := job.Every(time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				h := new(interruptedWatchHistory)
				diag := ncli.CheckedWriter(closedOutput{})
				j := job.Job{Name: "watch", Spec: spec, Run: func(context.Context) (string, error) {
					return "", nil
				}}
				a := &app{env: Env{Stdout: io.Discard}}
				opts := job.Options{History: h}
				err = a.scheduleWatch(ctx, j, opts, diag, false, tc.rounds)
				if !errors.Is(err, io.ErrClosedPipe) || errors.Is(err, context.Canceled) || h.writes != 1 {
					t.Fatalf("closed warning stream: %v, runs %d", err, h.writes)
				}
			})
		})
	}
}

func TestWatchHistoryFailureDoesNotPoisonNextRounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		spec, err := job.Every(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		h := new(interruptedWatchHistory)
		j := job.Job{Name: "watch", Spec: spec, Run: func(context.Context) (string, error) {
			return "published", nil
		}}
		var out, diag bytes.Buffer
		a := &app{env: Env{Stdout: &out}}
		err = a.scheduleWatch(t.Context(), j, job.Options{History: h}, ncli.CheckedWriter(&diag), false, 3)
		if !slices.Contains(failure.Classify(err), failure.CodeStorage) || h.writes != 3 ||
			strings.Count(out.String(), "failed") != 1 || strings.Count(out.String(), "succeeded") != 2 ||
			strings.Contains(out.String()+diag.String()+err.Error(), "private-history-detail") {
			t.Fatalf("history failure leaked or escaped its round: %v, %s, %s", err, &out, &diag)
		}
	})
}

func TestWatchThreePublishedRounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out, diag bytes.Buffer
		a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: &diag}}
		r, err := a.load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		round := refreshInputs(t, time.Now().Add(-time.Hour))
		r.App.Collector = round
		var observed []job.Run
		ctx := job.Observe(t.Context(), func(run job.Run) {
			observed = append(observed, run)
			round.failed = nil
			if len(observed) == 1 {
				round.failed = []string{"192.0.2.2"}
			}
			for i := range round.input.Outputs {
				round.input.Outputs[i].RecordedAt = time.Now().Add(time.Minute)
			}
			r.App.Collector = round
		})
		cmd := a.root()
		a.invocation = ncli.Configure(cmd)
		cmd.SetArgs([]string{"watch", "--all", "--rounds=3", "--every=@every 1m", "--json"})
		cmd.SetOut(&out)
		cmd.SetErr(&diag)
		err = cmd.ExecuteContext(ctx)
		var doc struct{ Result watchReport }
		if err == nil || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.Rounds != 3 || doc.Result.Failed != 1 ||
			len(doc.Result.Receipts) != 3 || len(observed) != 3 {
			t.Fatalf("three published rounds: %v, %s, %s", err, &out, &diag)
		}
		hist, err := runs.Open(filepath.Join(r.Data, "runs"), 200)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := hist.Last(t.Context(), "swtele.watch", 0)
		if err != nil || len(stored) != 3 {
			t.Fatalf("history: %v, %v", err, stored)
		}
		for i, status := range []job.Status{job.StatusSucceeded, job.StatusFailed, job.StatusSucceeded} {
			run := doc.Result.Receipts[i]
			if run.Status != status || observed[i].Status != status || stored[i].Status != status ||
				run.Summary != observed[i].Summary || run.Summary != stored[i].Summary ||
				strings.Contains(run.Summary, "失败 1 台") != (i == 1) || run.Started.Sub(stored[0].Started) != time.Duration(i)*time.Minute {
				t.Fatalf("round %d: observed %+v, stored %+v, returned %+v", i+1, observed[i], stored[i], run)
			}
		}
	})
}

func TestWatchCancellationAfterPublication(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"--once", "--rounds=1"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: io.Discard}}
			r, err := a.load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			round := refreshInputs(t, time.Now().Add(-time.Hour))
			round.failed = []string{"192.0.2.2"}
			r.App.Collector = round
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r.App.ArchivePublished = func(ctx context.Context, _ *workflow.View, _ []locate.Sighting) error {
				cancel()
				return errors.Join(ctx.Err(), errors.New("private-collector-detail"))
			}
			cmd := a.root()
			a.invocation = ncli.Configure(cmd)
			cmd.SetArgs([]string{"watch", "--all", mode, "--json"})
			cmd.SetOut(&out)
			cmd.SetErr(io.Discard)
			err = cmd.ExecuteContext(ctx)
			committed, ok := errors.AsType[*workflow.BatchCommittedError](err)
			batch, readErr := r.App.Ledgers.Latest(t.Context())
			if !errors.Is(err, context.Canceled) || !ok || readErr != nil || committed.Batch != batch {
				t.Fatalf("lost publication: %v, latest %q: %v", err, batch, readErr)
			}
			if !json.Valid(out.Bytes()) || strings.Contains(out.String(), "private-collector-detail") {
				t.Fatalf("invalid public receipt: %s", &out)
			}
			for _, want := range []string{batch, "cancelled", "采集 1/2 台", "失败 1 台"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("receipt lacks %q: %s", want, &out)
				}
			}
		})
	}
}

func TestWatchEventsPreserveValidNotifications(t *testing.T) {
	t.Parallel()
	high := []assess.Finding{
		{Rule: "invalid"},
		{Rule: "health.cpu", Severity: assess.SeverityHigh, Title: "CPU"},
	}
	events, err := watchEvents(time.Now(), high, nil)
	if !errors.Is(err, event.ErrInvalid) || len(events) != 1 || events[0].Summary != "health.cpu：CPU" {
		t.Fatalf("got events %+v and error %v", events, err)
	}
}

func TestWatchArchiveFailureStillAssessesPublishedDevices(t *testing.T) {
	t.Parallel()
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: io.Discard, Stderr: io.Discard}}
	r, err := a.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	round := refreshInputs(t, time.Now().Add(-time.Hour))
	round.input.Outputs[1].Raw = "Slot 1 CPU 0 CPU usage:\n      99% in last 5 minutes\n"
	r.App.Collector = round
	archiveErr := errors.New("archive unavailable")
	r.App.ArchivePublished = func(context.Context, *workflow.View, []locate.Sighting) error {
		return archiveErr
	}
	var sent int
	bus, err := event.NewBus(event.Route{Name: "test", Sink: event.SinkFunc(func(_ context.Context, events []event.Event) error {
		sent += len(events)
		return nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := a.watchRun(t.Context(), r, bus, device.Selector{}, nil)
	committed, ok := errors.AsType[*workflow.BatchCommittedError](err)
	if !errors.Is(err, archiveErr) || !ok || sent != 1 || !strings.Contains(summary, committed.Batch) ||
		!strings.Contains(summary, "高危发现 1") || strings.Contains(summary, "终端迁移 0") {
		t.Fatalf("summary %q, events %d, err %v", summary, sent, err)
	}
}

func TestCollectionStorageFailurePreservesCommit(t *testing.T) {
	t.Parallel()
	cause := errors.New("cleanup failed")
	err := collectionError("batch", "cleanup", cause)
	committed, ok := errors.AsType[*workflow.BatchCommittedError](err)
	if !ok || committed.Batch != "batch" || !errors.Is(err, cause) {
		t.Fatalf("committed batch and storage cause must survive: %v", err)
	}
	if _, ok := errors.AsType[*workflow.BatchCommittedError](collectionError("", "cleanup", cause)); ok {
		t.Fatal("unpublished collection returned a committed batch")
	}
}
