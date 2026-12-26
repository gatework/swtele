package bootstrap

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func TestRefreshEventsCountOnlyScheduledSessions(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"missing inventory", "unsupported platform"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f := newOnlineFixture(t)
			ds := f.parent.Ledger.Devices()
			// Normal inventory YAML may omit an ID and use the management address.
			inventory := f.c.inv.All()
			inventory[0].ID = ""
			if kind == "missing inventory" {
				inventory = inventory[:1]
			} else {
				inventory[1].Platform = "unsupported"
			}
			f.c.inv = fixtureInventory(t, inventory...)
			f.app.Inventory = f.c.inv.Inventory
			ds[2].Collected[swtele.DimCPU] = time.Now().UTC()
			var planned []int
			var started, finished []netip.Addr
			req := workflow.RefreshRequest{Devices: ds, Dims: []evidence.Dimension{swtele.DimCPU}, MaxAge: time.Hour,
				Events: workflow.CollectionEvents{
					Targets: func(n int) { planned = append(planned, n) },
					Started: func(h netip.Addr) { started = append(started, h) },
					Finished: func(h netip.Addr, success bool) {
						if !success {
							t.Errorf("unexpected failed session %s", h)
						}
						finished = append(finished, h)
					},
				},
			}
			res, next, err := f.app.Refresh(t.Context(), f.parent, req)
			want := []netip.Addr{ds[0].Identity.Mgmt}
			if err != nil || !slices.Equal(planned, []int{1}) || !slices.Equal(started, want) || !slices.Equal(finished, want) {
				t.Fatalf("scheduled %v started %v finished %v: %v", planned, started, finished, err)
			}
			if res.Batch == "" || len(res.Refreshed) != 1 || !slices.Equal(res.Failed, []string{ds[1].Identity.Mgmt.String()}) ||
				!slices.Equal(res.Failed, next.Manifest.Failed) || !slices.Equal(res.Fresh, []string{ds[2].Name()}) {
				t.Fatalf("refresh result %+v", res)
			}
			// Neither a cache hit nor a selection with zero collectible targets starts a phase.
			req.Devices = []*swtele.Device{next.Ledger.Device(ds[0].Identity.Mgmt.String())}
			res, same, err := f.app.Refresh(t.Context(), next, req)
			if err != nil || same != next || len(res.Fresh) != 1 || res.Batch != "" {
				t.Fatalf("cache hit %+v: %v", res, err)
			}
			// A replacement platform cannot inherit an old observation after a failed refresh.
			if kind == "unsupported platform" && next.Ledger.ByMgmt(ds[1].Identity.Mgmt) != nil {
				t.Fatal("inherited a device from a different platform")
			}
			req.Devices = []*swtele.Device{ds[1]}
			res, same, err = f.app.Refresh(t.Context(), next, req)
			if !errors.Is(err, ErrCollect) || same != next || !slices.Equal(res.Failed, []string{ds[1].Identity.Mgmt.String()}) {
				t.Fatalf("uncollectible target %+v: %v", res, err)
			}
			if len(planned) != 1 || len(started) != 1 || len(finished) != 1 {
				t.Fatalf("unexpected follow-up events %v, %v, %v", planned, started, finished)
			}
		})
	}
}
