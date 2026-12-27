package bootstrap

import (
	"net/netip"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/ledger"
)

func TestPathViewSeparatesPublicationOrderFromWallClock(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r, err := LoadSettings(ctx, nboot.Env{Home: t.TempDir()}, Settings{Disabled: true, Query: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	st := r.App.Ledgers.(*store.Store)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	publish := func(when time.Time, prev string) ledger.Manifest {
		t.Helper()
		m := ledger.Manifest{At: when, Previous: prev}
		saved, err := st.Publish(ctx, prev, m, []*swtele.Device{swtele.New(id, when)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	first := publish(at.Add(time.Hour), "")
	second := publish(at, first.Batch)
	check := func() {
		t.Helper()
		a := r.Archive()
		v, _, err := a.PathView(ctx, first.Batch, time.Time{}, nil, true)
		if err != nil || v.Prev != nil {
			t.Fatalf("first publication acquired a future comparison: %+v, %v", v, err)
		}
		v, _, err = a.PathView(ctx, second.Batch, time.Time{}, nil, true)
		if err != nil || v.Prev == nil || v.Prev.Batch != first.Batch {
			t.Fatalf("comparison lost the actual predecessor: %+v, %v", v, err)
		}
		v, _, err = a.PathView(ctx, "", first.At, nil, false)
		if err != nil || v.Manifest.Batch != first.Batch {
			t.Fatalf("time selection no longer uses the wall clock: %+v, %v", v, err)
		}
		p, ok, err := a.SelectBatch(ctx, "", first.At)
		if err != nil || !ok || p.Batch != first.Batch {
			t.Fatalf("wrong time cutoff: %+v, %v", p, err)
		}
	}
	check()
	if _, err := r.App.PruneFiles(ctx, 1); err != nil {
		t.Fatal(err)
	}
	check()
}
