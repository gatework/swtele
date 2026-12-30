package cli

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

func TestReceiptRequiresMatchingObservation(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "nxos", Labels: map[string]string{"view": "blue"}}
	d := swtele.New(id, at)
	d.L3.ARP = []swtele.ARPEntry{{VLAN: 10, VRF: "blue", MAC: swtele.MAC{2, 0, 0, 0, 0, 7}, IP: netip.MustParseAddr("192.0.2.7")}}
	d.Observe(swtele.DimARP, evidence.StatusComplete)
	d.Collect(swtele.DimARP, at)
	member := environment.Member{Device: id, Receipt: cache.Receipt{
		Device: id, Stored: true,
		Dimensions: []cache.DimensionReceipt{{Dimension: swtele.DimARP, Status: evidence.StatusComplete, ObservedAt: at}},
	}}
	if got := collectionLocations("run", &member, d); len(got) != 1 || got[0].VLAN != 10 || got[0].VRF != "blue" {
		t.Fatalf("missing matching binding: %+v", got)
	}
	for _, tc := range []struct {
		manifest ledger.Manifest
		want     int
	}{
		{ledger.Manifest{}, 1},
		{ledger.Manifest{Failed: []string{id.Mgmt.String()}}, 0},
		{ledger.Manifest{SourceHosts: []string{"192.0.2.99"}}, 0},
	} {
		copyMember := member
		locationProjector("run", tc.manifest, []*swtele.Device{d})(&copyMember)
		if len(copyMember.Locations) != tc.want {
			t.Fatalf("unexpected projection: %+v, want %d locations", copyMember.Locations, tc.want)
		}
	}
	member.Device = id.Clone()
	member.Device.Labels["view"] = "green"
	member.Receipt.Device = member.Device
	if got := collectionLocations("run", &member, d); len(got) != 0 {
		t.Fatalf("foreign binding: %+v", got)
	}
	l := ledger.New("run", at, []*swtele.Device{d})
	m := ledger.Manifest{Devices: []string{id.Mgmt.String()}, Receipts: []cache.Receipt{member.Receipt}}
	rows := observedMembers(l, m, device.Selector{})
	got := rows[id.Mgmt]
	if !got.Observed.IsZero() || got.Collected != 0 || got.Gap != "no_observation" {
		t.Fatalf("foreign observations entered status: %+v", got)
	}
}

func TestPublishCollectionMarksEnvironmentCommitOnlyAfterSuccess(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	var spool environment.CaptureSpool
	c := environment.NewCollection("swtele", time.Now())
	c.Finished = time.Now()
	original := []cache.Receipt{{Device: device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}, Source: cache.SourceUnavailable, Failure: failure.CodeTimeout}}
	run := ledger.Manifest{Receipts: original}
	if err := publishCollection(t.Context(), root, "../invalid", c, &spool, &run, nil); err == nil || run.Receipts[0].BatchStored {
		t.Fatalf("failed commit: %v", err)
	}
	if err := publishCollection(t.Context(), root, "lab", c, &spool, &run, nil); err != nil {
		t.Fatal(err)
	}
	if original[0].BatchStored || !run.Receipts[0].BatchStored || run.Receipts[0].Stored {
		t.Fatalf("mixed storage outcomes: before=%+v after=%+v", original, run.Receipts)
	}
}

type proofRound struct{ oneHostRound }

func (o proofRound) Refresh(ctx context.Context, hosts []netip.Addr, dims []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	targets, err := o.Targets(device.Selector{}, nil)
	if err != nil {
		return workflow.CollectResult{}, err
	}
	d := targets[0].Normalize()
	raw := o.input
	raw.DeviceKey = cache.DeviceKey(d, "")
	raw.Outputs = raw.Outputs[1:]
	raw.Outputs[0].Identity = cache.IdentityMatched
	raw.Outputs[0].CollectionID = "run"
	rc := ops.Receipt(d, ops.CommandSet{swtele.DimCPU: {"display cpu-usage"}}, dims, raw, cache.SourceCollected, nil)
	if err := events.Observe(raw); err != nil {
		return workflow.CollectResult{}, err
	}
	return workflow.CollectResult{Devices: 1, Collected: 1, Captures: []capture.Capture{raw}, Receipts: []cache.Receipt{rc}}, ctx.Err()
}

func TestCollectionBeforeLedgerProjection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	home := t.TempDir()
	a := &app{env: Env{Home: home, Now: time.Now}}
	r, err := a.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	round := proofRound{refreshInputs(t, time.Now())}
	r.App.Refresher = round
	ids, _ := round.Targets(device.Selector{}, nil)
	r.Inventory, _ = device.New(ids)
	r.App.Inventory = r.Inventory
	ids = r.Inventory.All()
	env := nboot.Env{Home: home, App: "swtele"}
	name := env.EnvironmentName(r.Environment)
	path, err := environment.Path(env.DatabaseTarget(name), name)
	if err != nil {
		t.Fatal(err)
	}
	collect := func() (workflow.RefreshResult, error) {
		base, err := r.App.CollectionBase(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		target := base.Ledger.ByMgmt(ids[0].Mgmt)
		if target == nil {
			target = swtele.New(ids[0], time.Time{})
		}
		req := workflow.RefreshRequest{Dims: []evidence.Dimension{swtele.DimCPU}, Devices: []*swtele.Device{target}, Inventory: true}
		res, _, err := a.refreshAndPublish(ctx, r, r.App, base, req)
		return res, err
	}
	verify := func(res workflow.RefreshResult, kind string) {
		t.Helper()
		members, err := environment.CollectionMembers(ctx, path, "swtele", res.CollectionID, device.Selector{})
		if err != nil || len(members) != 1 || len(members[0].Capture.Outputs) != 1 {
			t.Fatalf("replay: %v %v", res.CollectionID, err)
		}
		var holds int
		err = environment.Read(ctx, path, func(db *sql.DB) error {
			return db.QueryRowContext(ctx, "SELECT count(*) FROM private_collection_holds WHERE collection_id=? AND kind=?", res.CollectionID, kind).Scan(&holds)
		})
		if err != nil || holds != 1 {
			t.Fatalf("holds: %s %d %v", kind, holds, err)
		}
	}
	res, err := collect()
	if err != nil || res.Batch == "" || res.CollectionID == "" || res.ProjectionStatus != "complete" || res.Import.Manifest.CollectionID != res.CollectionID {
		t.Fatalf("publish: %s %s %s %v", res.Batch, res.CollectionID, res.ProjectionStatus, err)
	}
	verify(res, "swtele_ledger")
	m := res.Import.Manifest
	if reusedCollection(m, res.Receipts) != res.CollectionID {
		t.Fatal("matching receipt lost its collection")
	}
	other := res.Receipts[0].Clone()
	other.Dimensions[0].Commands[0].Digest = evidence.DigestString("different answer")
	if reusedCollection(m, []cache.Receipt{other}) != "" {
		t.Error("same timestamp attributed different evidence to an unrelated collection")
	}
	other.Dimensions = nil
	if reusedCollection(m, []cache.Receipt{other}) != "" {
		t.Error("empty evidence linked to an acquisition")
	}
	m.Receipts = nil
	if reusedCollection(m, res.Receipts) != "" {
		t.Fatal("inherited evidence linked to unrelated acquisition")
	}
	// Fail after the history transaction has inserted the batch header and
	// exchanged holds, but before any derived member can commit.
	setFault := func(stmt string) {
		t.Helper()
		db, err := environment.OpenWriter(ctx, path, name)
		if err != nil {
			t.Fatal(err)
		}
		err = db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, stmt)
			return err
		})
		if err = errors.Join(err, db.Close()); err != nil {
			t.Fatal(err)
		}
	}
	setFault("CREATE TRIGGER abort_projection BEFORE INSERT ON hist_member BEGIN SELECT RAISE(ABORT,'projection fault'); END")
	broken, err := collect()
	if err == nil || broken.Batch == "" || broken.ProjectionStatus != "incomplete" {
		t.Fatalf("projection committed despite injected failure: %v", err)
	}
	verify(broken, "swtele_pending")
	if got, _, err := environment.ListHolds(ctx, path, name, environment.Hold{CollectionID: broken.CollectionID, Kind: "swtele_ledger"}, 1, 0); err != nil || len(got) != 0 {
		t.Fatalf("premature ledger hold %v %v", got, err)
	}
	setFault("DROP TRIGGER abort_projection")
	if _, err := r.BackfillHistory(ctx); err != nil {
		t.Fatal(err)
	}
	verify(broken, "swtele_ledger")
	if got, _, err := environment.ListHolds(ctx, path, name, environment.Hold{CollectionID: broken.CollectionID, Kind: "swtele_pending"}, 1, 0); err != nil || len(got) != 0 {
		t.Fatalf("pending hold after backfill %v %v", got, err)
	}
	archiveErr := errors.New("archive interrupted")
	r.App.ArchivePublished = func(context.Context, *workflow.View, []locate.Sighting) error { return archiveErr }
	partial, err := collect()
	if !errors.Is(err, archiveErr) || partial.Batch == "" || partial.CollectionID == res.CollectionID || partial.ProjectionStatus != "incomplete" {
		t.Fatalf("partial: %s %s %s %v", partial.Batch, partial.CollectionID, partial.ProjectionStatus, err)
	}
	verify(partial, "swtele_pending")
	if _, err := r.BackfillHistory(ctx); err != nil {
		t.Fatal(err)
	}
	verify(partial, "swtele_ledger")
	r.App.Retain = 1
	expiry := time.Now().Add(400 * 24 * time.Hour)
	if _, err := r.PruneHistory(ctx, expiry, true); err != nil {
		t.Fatal(err)
	}
	verify(res, "swtele_ledger")
	if _, err := r.PruneHistory(ctx, expiry, false); err != nil {
		t.Fatal(err)
	}
	verify(partial, "swtele_ledger")
	var holds int
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		return db.QueryRowContext(ctx, "SELECT count(*) FROM private_collection_holds WHERE collection_id=?", res.CollectionID).Scan(&holds)
	})
	if err != nil || holds != 0 {
		t.Fatalf("expired hold: %d %v", holds, err)
	}
}

func TestInterruptedProjectionProtectsUsableReceipts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, available := range []bool{false, true} {
		root := t.TempDir()
		p := publication{root: root, name: "lab", now: time.Now, c: environment.NewCollection("swtele", time.Now())}
		d := device.Device{ID: "device", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
		r := cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeTimeout}
		if available {
			raw := refreshInputs(t, time.Now()).input
			raw.DeviceKey = r.DeviceKey()
			raw.Outputs = raw.Outputs[1:]
			r = ops.Receipt(d, ops.CommandSet{swtele.DimCPU: {"display cpu-usage"}}, []evidence.Dimension{swtele.DimCPU}, raw, cache.SourceCollected, nil)
			if err := p.spool.Put(ctx, raw); err != nil {
				t.Fatal(err)
			}
		}
		// A canceled preparation falls back to the bounded independent commit.
		interrupted, cancel := context.WithCancel(ctx)
		cancel()
		run := workflow.CollectResult{Receipts: []cache.Receipt{r}}
		if err := p.finish(interrupted, "", &run); err != nil {
			t.Fatal(err)
		}
		if run.CollectionID != p.c.ID || !run.Receipts[0].BatchStored {
			t.Fatal("lost evidence commit")
		}
		path, _ := environment.Path(root, p.name)
		items, _, err := environment.ListHolds(ctx, path, p.name, environment.Hold{CollectionID: p.c.ID, Kind: "swtele_pending"}, 1, 0)
		if err != nil || (len(items) == 1) != available {
			t.Fatalf("available=%v holds=%v err=%v", available, items, err)
		}
	}
}
