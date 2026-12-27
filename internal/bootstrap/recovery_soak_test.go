package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

// Both writers must have read the same LATEST before either publishes.
type competingSource struct {
	workflow.Source
	ready func()
	start <-chan struct{}
}

func (s competingSource) Hosts(ctx context.Context) ([]netip.Addr, error) {
	s.ready()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.start:
		return s.Source.Hosts(ctx)
	}
}

func TestPublicationRecoverySoak(t *testing.T) {
	t.Parallel()
	count := os.Getenv("SWTELE_SOAK_BATCHES")
	if count == "" {
		t.Skip("set SWTELE_SOAK_BATCHES to run the publication recovery exercise")
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < 4 {
		t.Fatal("SWTELE_SOAK_BATCHES must be an integer >= 4")
	}

	ctx := t.Context()
	env := nboot.Env{Home: t.TempDir()}
	open := func() *Resources {
		t.Helper()
		r, err := LoadSettings(ctx, env, Settings{Disabled: true, Query: true, Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		r.App.Retain = 2
		return r
	}
	host := netip.MustParseAddr("192.0.2.1")
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	samples := make(map[string]time.Time)
	var last string
	for i := range n {
		sample := base.Add(time.Duration(i) * time.Second)
		// Repeated publication times and rollbacks must not reuse a batch.
		at := base.Add(time.Duration(i%3) * time.Second)
		src, err := Source(seedDir(t, sample, host))
		if err != nil {
			t.Fatal(err)
		}
		fault := i%3 == 0
		id := competingBuilds(t, open(), open(), src, at, fault)
		if id <= last {
			t.Fatalf("round %d: batch %s after %s", i, id, last)
		}
		samples[id], last = sample, id
		r := open()
		if latest, err := r.App.Ledgers.Latest(ctx); err != nil || latest != last {
			t.Fatalf("round %d: reopened latest %q want %q: %v", i, latest, last, err)
		}
		if fault {
			if result, err := r.BackfillHistory(ctx); err != nil || result.Indexed != 1 {
				t.Fatalf("round %d: recovery %+v: %v", i, result, err)
			}
			if _, err := r.App.PruneFiles(ctx, r.App.Retain); err != nil {
				t.Fatal(err)
			}
		}
		if ids, err := r.App.Ledgers.BatchesContext(ctx); err != nil || len(ids) != min(i+1, 2) {
			t.Fatalf("round %d: retained %d files: %v", i, len(ids), err)
		}
	}
	r := open()
	if result, err := r.BackfillHistory(ctx); err != nil || result.Indexed != 0 || result.Skipped != 2 {
		t.Fatalf("repeat recovery %+v: %v", result, err)
	}
	points, err := sqlite.BatchPoints(ctx, r.database())
	if err != nil || len(points) != n {
		t.Fatalf("archive has %d batches, want %d: %v", len(points), n, err)
	}
	for id, sample := range samples {
		l, m, err := sqlite.LoadBatch(ctx, r.database(), points[id])
		if err != nil || m.Batch != id || l.Len() != 1 {
			t.Fatalf("replay %s: %v", id, err)
		}
		if d := l.ByMgmt(host); d == nil || !d.CollectedAt(swtele.DimCPU).Equal(sample) {
			t.Fatalf("replay %s lost the original sample", id)
		}
	}
}

func competingBuilds(t *testing.T, a, b *Resources, src workflow.Source, at time.Time, fault bool) string {
	t.Helper()
	ctx := t.Context()
	interrupted := errors.New("synthetic archive interruption")
	type result struct {
		out workflow.ImportResult
		err error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	var ready sync.WaitGroup
	for _, r := range []*Resources{a, b} {
		r.App.Now = func() time.Time { return at }
		if fault {
			r.App.ArchivePublished = func(context.Context, *workflow.View, []locate.Sighting) error { return interrupted }
		}
		ready.Add(1)
		go func() {
			arrive := sync.OnceFunc(ready.Done)
			defer arrive() // unblock the other build on early failure
			source := competingSource{Source: src, ready: arrive, start: start}
			out, err := r.App.Build(ctx, source, nil, device.Selector{}, ledger.Manifest{})
			results <- result{out, err}
		}()
	}
	ready.Wait()
	close(start)
	win, lose := <-results, <-results
	if errors.Is(win.err, store.ErrBatchChanged) {
		win, lose = lose, win
	}
	if !errors.Is(lose.err, store.ErrBatchChanged) || lose.out.Manifest.Batch != "" {
		t.Fatalf("expected exactly one stale writer, got %v and %v", win.err, lose.err)
	}
	id := win.out.Manifest.Batch
	if fault {
		committed, ok := errors.AsType[*workflow.BatchCommittedError](win.err)
		if !ok || !errors.Is(win.err, interrupted) || committed.Batch != id {
			t.Fatalf("lost commit receipt for %q: %v", id, win.err)
		}
	} else if win.err != nil {
		t.Fatal(win.err)
	}
	return id
}
