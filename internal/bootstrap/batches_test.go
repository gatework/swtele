package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sightings"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

type onlineFixture struct {
	app    *workflow.App
	c      *collector
	dial   *fakeDialer
	source workflow.Source
	parent *workflow.View
}

// Two selected hosts and one outside the site form the parent fleet.
func newOnlineFixture(t *testing.T) onlineFixture {
	t.Helper()
	var devices []device.Device
	var hosts []netip.Addr
	for i, site := range []string{"hq", "hq", "branch"} {
		h := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		d := device.Device{ID: h.String(), Mgmt: h, Site: site, Platform: "h3c"}
		devices, hosts = append(devices, d), append(hosts, h)
	}
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := nsnap.Open(filepath.Join(dir, "raw"))
	if err != nil {
		t.Fatal(err)
	}
	fd := &fakeDialer{offline: map[netip.Addr]bool{}}
	c := &collector{creds: credential.Static{Username: "u", Password: secret.New("p")}, inv: fixtureInventory(t, devices...),
		raw: raw, configurations: filepath.Join(dir, "configurations"), snapshots: testSnapshots(t), liveDialer: func() (ops.Dialer, error) { return fd, nil }, workers: 1, timeout: time.Minute}
	app := &workflow.App{Ledgers: st, StageInputs: func(ctx context.Context) (workflow.InputStage, error) { return st.StageInputs(ctx) }, Decoder: decoder{loc: time.UTC}, Collector: c, Refresher: c, Inventory: c.inv.Inventory, OpenSource: Source}
	source, err := Source(seedDir(t, time.Now().Add(-48*time.Hour), hosts...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Build(t.Context(), source, nil, device.Selector{}, ledger.Manifest{}); err != nil {
		t.Fatal(err)
	}
	v, err := app.Open(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	return onlineFixture{app: app, c: c, dial: fd, source: source, parent: v}
}

func TestBuildReportsPartialCoverage(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	h := f.parent.Ledger.Devices()[0].Identity.Mgmt
	c, err := f.source.Load(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	c.Outputs = append(c.Outputs, capture.Output{
		Command: "display arp all", Raw: "display arp all\nunrecognized synthetic row\n<sw>",
		Prompt: c.Prompt, RecordedAt: c.Outputs[0].RecordedAt,
	})
	if err := nsnap.WriteDir(t.Context(), filepath.Join(f.source.Name(), h.String()), c); err != nil {
		t.Fatal(err)
	}
	out, err := f.app.Build(t.Context(), f.source, nil, device.Selector{}, ledger.Manifest{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.Manifest.Partial, []string{h.String()}) {
		t.Fatalf("partial hosts = %v, want [%s]", out.Manifest.Partial, h)
	}
}

func TestCollectUpdatesOnlySuccessfulTargets(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ds := f.parent.Ledger.Devices()
	h := ds[0].Identity.Mgmt
	cached, err := f.source.Load(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	cached.Host = netip.MustParseAddr("192.0.2.99")
	if err := f.c.raw.Save(t.Context(), cached); err != nil {
		t.Fatal(err)
	}
	f.dial.offline[ds[1].Identity.Mgmt] = true
	sel, err := device.ParseSelector("site=hq")
	if err != nil {
		t.Fatal(err)
	}
	var archived *workflow.View
	f.app.ArchivePublished = func(_ context.Context, v *workflow.View, _ []locate.Sighting) error {
		archived = v
		return nil
	}
	cr, ir, err := f.app.Collect(t.Context(), sel, nil, workflow.CollectionEvents{})
	if err != nil {
		t.Fatal(err)
	}
	if archived == nil || archived.Prev == nil || cr.View == nil || archived.ComparisonBase() == nil ||
		archived.ComparisonBase().Manifest.Batch != f.parent.Manifest.Batch ||
		archived.Prev != cr.View.Prev || archived.Prev.Len() != len(ds) || archived.Ledger.Len() != len(ds) {
		t.Fatal("archive projection did not receive the complete published fleet and its exact parent")
	}
	if cr.Devices != 2 || ir.Decoded != 1 || ir.Manifest.Parent != f.parent.Manifest.Batch ||
		!slices.Equal(ir.Manifest.Refreshed.Hosts, []string{h.String()}) || !slices.Equal(ir.Manifest.Failed, []string{ds[1].Identity.Mgmt.String()}) {
		t.Fatalf("round = %d/%d, manifest %+v", cr.Collected, cr.Devices, ir.Manifest)
	}
	v, err := f.app.Open(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Ledger.Devices()) != 3 || v.Ledger.Device(cached.Host.String()) != nil {
		t.Fatal("cached host entered the fleet")
	}
	for _, d := range ds[1:] {
		got := v.Ledger.Device(d.Identity.Mgmt.String())
		if got == nil || !got.Observed.Equal(d.Observed) {
			t.Fatal("uncollected evidence changed")
		}
	}
	f.dial.offline[h] = true
	_, _, err = f.app.Collect(t.Context(), sel, nil, workflow.CollectionEvents{})
	latest, lerr := f.app.Ledgers.Latest(t.Context())
	if !errors.Is(err, workflow.ErrNoCaptures) || lerr != nil || latest != v.Manifest.Batch {
		t.Fatalf("failed round published: %s %v %v", latest, err, lerr)
	}
}

type stageFaultStore struct {
	*store.Store
	closeErr error
	closes   int
}

func (s *stageFaultStore) StageInputs(ctx context.Context) (workflow.InputStage, error) {
	stage, err := s.Store.StageInputs(ctx)
	if err != nil {
		return nil, err
	}
	return stageCloseFault{stage, s}, nil
}

type stageCloseFault struct {
	workflow.InputStage
	store *stageFaultStore
}

func (s stageCloseFault) Close() error {
	s.store.closes++
	return errors.Join(s.InputStage.Close(), s.store.closeErr)
}

func TestCollectStageCloseError(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		primary   error
		committed bool
	}{
		{"before publication", errors.New("freeze failed"), false},
		{"after publication", context.Canceled, true},
		{"cleanup only", nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newOnlineFixture(t)
			st := &stageFaultStore{Store: f.app.Ledgers.(*store.Store), closeErr: errors.New("stage close failed")}
			f.app.Ledgers = st
			f.app.StageInputs = st.StageInputs
			if tt.committed {
				f.app.ArchivePublished = func(context.Context, *workflow.View, []locate.Sighting) error { return tt.primary }
			} else {
				f.app.FreezeExternal = func(context.Context, *ledger.Manifest, map[netip.Addr]device.Device) error { return tt.primary }
			}
			cr, ir, err := f.app.Collect(t.Context(), device.Selector{}, nil, workflow.CollectionEvents{})
			if st.closes != 1 || !errors.Is(err, st.closeErr) || tt.primary != nil && !errors.Is(err, tt.primary) {
				t.Fatalf("stage closes = %d, error = %v, primary = %v", st.closes, err, tt.primary)
			}
			latest, readErr := st.Latest(t.Context())
			if readErr != nil {
				t.Fatal(readErr)
			}
			committed, ok := errors.AsType[*workflow.BatchCommittedError](err)
			if !tt.committed {
				if ok || ir.Manifest.Batch != "" || cr.View != nil || latest != f.parent.Manifest.Batch {
					t.Fatalf("failed collection reported a new batch %q, latest %q, error %v", ir.Manifest.Batch, latest, err)
				}
				return
			}
			if !ok || latest == f.parent.Manifest.Batch || committed.Batch != latest || ir.Manifest.Batch != latest ||
				cr.View == nil || cr.View.Manifest.Batch != latest {
				t.Fatalf("lost published batch %q, latest %q, error %v", ir.Manifest.Batch, latest, err)
			}
		})
	}
}

func TestRefreshRejectsUnverifiedInputs(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	ds := f.parent.Ledger.Devices()
	f.app.OpenSource = func(string) (workflow.Source, error) { return nil, workflow.ErrNoSource }
	for i, d := range ds[:2] {
		c, err := f.source.Load(ctx, d.Identity.Mgmt)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			c.Outputs[0].Raw += "\n" // same time and facts, different raw input
		}
		if err := f.c.raw.Save(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	req := workflow.RefreshRequest{Devices: ds, Dims: []evidence.Dimension{swtele.DimCPU}}
	res, next, err := f.app.Refresh(ctx, f.parent, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Refreshed) != 1 || len(f.dial.asked) != 1 || !slices.Equal(res.Failed, []string{"192.0.2.2", "192.0.2.3"}) ||
		!slices.Equal(res.Failed, next.Manifest.Failed) {
		t.Fatalf("refresh %+v failed %v", res, next.Manifest.Failed)
	}
	req.Devices = next.Ledger.Devices()[1:]
	// Even when the interface model could be built from the new CPU answer,
	// both unverified hosts retain their actual parent rows.
	res, same, err := f.app.Refresh(ctx, next, req)
	if !errors.Is(err, workflow.ErrNoSource) || same != next || res.Batch != "" || len(f.dial.asked) != 1 {
		t.Fatalf("missing parent %+v %v", res, err)
	}
	for _, d := range req.Devices {
		if d.Interfaces.Get("GE1/0/1") == nil || !d.Observed.Equal(ds[1].Observed) {
			t.Fatal("lost parent evidence")
		}
	}
	// A subsequent refresh of the successful device can use the committed cache.
	req.Devices = next.Ledger.Devices()[:1]
	if _, _, err := f.app.Refresh(ctx, next, req); err != nil {
		t.Fatal(err)
	}
}

func TestCPURefreshKeepsAttachmentObservationTime(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	h := f.parent.Ledger.Devices()[0].Identity.Mgmt
	c, err := f.source.Load(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	at := c.Outputs[0].RecordedAt
	const mac = "0200-0000-000a"
	for cmd, body := range map[string]string{
		"display arp all":     "IP address      MAC address    VLAN/VSI name Interface                Aging Type\n192.0.2.10       " + mac + " 10 GE1/0/1  959 D\n",
		"display mac-address": "MAC Address      VLAN ID    State            Port/Nickname            Aging\n" + mac + " 10 Learned GE1/0/1 Y\n",
	} {
		c.Outputs = append(c.Outputs, capture.Output{Command: cmd, Raw: body, Prompt: c.Prompt, RecordedAt: at})
	}
	if err := nsnap.WriteDir(ctx, filepath.Join(f.source.Name(), h.String()), c); err != nil {
		t.Fatal(err)
	}
	f.app.History, err = sightings.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.Build(ctx, f.source, nil, device.Selector{}, ledger.Manifest{}); err != nil {
		t.Fatal(err)
	}
	v, err := f.app.Open(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	res, _, err := f.app.Refresh(ctx, v, workflow.RefreshRequest{Devices: v.Ledger.Devices()[:1], Dims: []evidence.Dimension{swtele.DimCPU}})
	if err != nil {
		t.Fatal(err)
	}
	records, err := f.app.History.Records(ctx, "", "192.0.2.10", "")
	if err != nil || len(records) != 1 || !records[0].Last.Equal(at) || records[0].Batch != v.Manifest.Batch || res.Batch == "" {
		t.Fatalf("attachment observation %+v, %v", records, err)
	}
}

func TestRefreshFreshnessRequiresCoveredAndTimedDimensions(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.parent.Ledger.Devices()[0]
	ctx := t.Context()
	req := workflow.RefreshRequest{Devices: []*swtele.Device{d}, Dims: []evidence.Dimension{swtele.DimCPU}, MaxAge: 7 * 24 * time.Hour}
	if res, _, err := f.app.Refresh(ctx, f.parent, req); err != nil || len(res.Fresh) != 1 {
		t.Fatalf("fresh %+v %v", res, err)
	}
	f.dial.offline[d.Identity.Mgmt] = true
	for _, status := range []evidence.Status{evidence.StatusFailed, evidence.StatusPartial, evidence.StatusNotRequested} {
		d.Coverage = d.Coverage.With(swtele.DimCPU, status)
		if _, _, err := f.app.Refresh(ctx, f.parent, req); !errors.Is(err, workflow.ErrNoCaptures) {
			t.Fatalf("treated %s as fresh: %v", status, err)
		}
	}
	d.Coverage = d.Coverage.With(swtele.DimCPU, evidence.StatusComplete)
	delete(d.Collected, swtele.DimCPU)
	if _, _, err := f.app.Refresh(ctx, f.parent, req); !errors.Is(err, workflow.ErrNoCaptures) {
		t.Fatalf("missing timestamp: %v", err)
	}
	d.Collect(swtele.DimCPU, d.Observed)
	req.Dims = nil
	if _, _, err := f.app.Refresh(ctx, f.parent, req); !errors.Is(err, workflow.ErrNoCaptures) {
		t.Fatalf("incomplete profile: %v", err)
	}
}

func TestRefreshRequiresParentInputDigest(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.parent.Ledger.Devices()[0]
	digests := f.parent.Manifest.Inputs
	f.parent.Manifest.Inputs = nil
	c, err := f.source.Load(t.Context(), d.Identity.Mgmt)
	if err != nil {
		t.Fatal(err)
	}
	c.Outputs = c.Outputs[1:] // same collection time, missing interface model
	if err := f.c.raw.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	openSource := f.app.OpenSource
	f.app.OpenSource = nil
	req := workflow.RefreshRequest{Devices: []*swtele.Device{d}, Dims: []evidence.Dimension{swtele.DimCPU}}
	if _, _, err := f.app.Refresh(t.Context(), f.parent, req); !errors.Is(err, workflow.ErrNoSource) {
		t.Fatalf("unverified legacy input: %v", err)
	}
	f.app.OpenSource = openSource
	if _, _, err := f.app.Refresh(t.Context(), f.parent, req); !errors.Is(err, workflow.ErrNoSource) {
		t.Fatalf("missing digest allowed source reuse: %v", err)
	}
	f.parent.Manifest.Inputs = digests
	_, next, err := f.app.Refresh(t.Context(), f.parent, req)
	if err != nil || next.Ledger.Device(d.Identity.Mgmt.String()).Interfaces.Get("GE1/0/1") == nil {
		t.Fatalf("verified legacy input: %v", err)
	}
}

func TestRefreshNamedParentAndConcurrentLatest(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	if _, err := f.app.Build(ctx, f.source, nil, device.Selector{}, ledger.Manifest{}); err != nil {
		t.Fatal(err)
	}
	v, err := f.app.Open(ctx, f.parent.Manifest.Batch, true)
	if err != nil {
		t.Fatal(err)
	}
	req := workflow.RefreshRequest{Devices: v.Ledger.Devices()[:1], Dims: []evidence.Dimension{swtele.DimCPU}}
	_, next, err := f.app.Refresh(ctx, v, req)
	if err != nil || next.Prev == nil || next.Prev.Batch != v.Manifest.Batch {
		t.Fatalf("named parent comparison: %v", err)
	}
	if _, _, err := f.app.Refresh(ctx, v, req); !errors.Is(err, store.ErrBatchChanged) {
		t.Fatalf("overtaken view published: %v", err)
	}
}

func TestRefreshVerifiesRecordedPrompts(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	h := f.parent.Ledger.Devices()[0].Identity.Mgmt
	f.dial.recorded = &capture.Prompts{Before: "\x00<before>", After: " <after> "}
	sel, err := device.ParseSelector(h.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.app.Collect(ctx, sel, nil, workflow.CollectionEvents{}); err != nil {
		t.Fatal(err)
	}
	f.app.OpenSource = nil
	// netops keeps the last complete capture in .old during a save.
	dir := filepath.Join(f.c.raw.Root(), h.String())
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	v, err := f.app.Open(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	req := workflow.RefreshRequest{Devices: v.Ledger.Devices()[:1], Dims: []evidence.Dimension{swtele.DimCPU}}
	_, v, err = f.app.Refresh(ctx, v, req)
	if err != nil {
		t.Fatalf("stored live input did not round trip: %v", err)
	}
	c, ok, err := f.c.raw.Load(ctx, h)
	if err != nil || !ok {
		t.Fatalf("load: %v", err)
	}
	c.Outputs[0].RecordedPrompts.Before = "<changed>"
	if err := f.c.raw.Save(ctx, c); err != nil {
		t.Fatal(err)
	}
	req.Devices = v.Ledger.Devices()[:1]
	if _, _, err := f.app.Refresh(ctx, v, req); !errors.Is(err, workflow.ErrNoSource) {
		t.Fatalf("changed recorded prompt: %v", err)
	}
}

func TestAcquisitionExcludesInventoryAndObservedIdentitiesBeforeOpeningSessions(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	inventory := f.c.inv.All()
	for i := range inventory {
		inventory[i].Vendor, inventory[i].Model = "H3C", "S5130"
	}
	inventory[1].Name = "lab-sw"
	f.c.inv = fixtureInventory(t, inventory...)
	f.app.Inventory = f.c.inv.Inventory
	sel, err := device.ParseSelection([]string{"site=hq,vendor=h3c,model=S51*"}, []string{"hostname=LAB-*"})
	if err != nil {
		t.Fatal(err)
	}
	cr, _, err := f.app.Collect(t.Context(), sel, nil, workflow.CollectionEvents{})
	if err != nil || cr.Devices != 1 || len(cr.Receipts) != 1 || cr.Receipts[0].Device.Mgmt != inventory[0].Mgmt {
		t.Fatalf("unexpected collection targets: %+v %v", cr.Receipts, err)
	}
	f.c.liveDialer = func() (ops.Dialer, error) { t.Fatal("empty selection initialized a dialer"); return nil, ErrCollect }
	none, err := device.ParseSelection(nil, []string{"ip=192.0.2.1-3"})
	if err != nil {
		t.Fatal(err)
	}
	cr, _, err = f.app.Collect(t.Context(), none, nil, workflow.CollectionEvents{})
	if cr.Devices != 0 || !errors.Is(err, workflow.ErrNoCaptures) {
		t.Fatalf("empty scope: %d %v", cr.Devices, err)
	}
}

func TestReassignedAddressIsNeverARefreshSeed(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	ds := f.parent.Ledger.Devices()
	if len(ds) < 2 {
		t.Fatal("missing parent devices")
	}
	inv := f.c.inv.All()
	for i, d := range ds {
		next := d.Identity
		if i < 2 {
			next.ID = "new-" + next.Mgmt.String()
		}
		inv[i] = next
	}
	f.c.inv = fixtureInventory(t, inv...)
	f.app.Inventory = f.c.inv.Inventory
	res, v, err := f.app.Refresh(ctx, f.parent, workflow.RefreshRequest{Devices: ds[:1], Dims: []evidence.Dimension{swtele.DimCPU}, MaxAge: 72 * time.Hour, Inventory: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Fresh) > 0 || len(res.Refreshed) != 1 {
		t.Fatalf("reused old identity: %+v", res)
	}
	got := v.Ledger.Device(ds[0].Identity.Mgmt.String())
	if got == nil || got.Identity.ID != inv[0].ID || got.Interfaces.Get("GE1/0/1") != nil {
		t.Fatalf("old interface evidence reused: %+v", got)
	}
	stored, err := f.app.Open(ctx, res.Batch, true)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Ledger.Device(ds[1].Identity.Mgmt.String()) != nil {
		t.Fatal("carried a reassigned identity forward")
	}
	snap, err := f.app.Ledgers.Metrics(ctx, res.Batch)
	if _, ok := snap.Devices[ds[1].Identity.Mgmt.String()]; err != nil || ok {
		t.Fatalf("retired identity in derived metrics: %v, %v", ok, err)
	}
	if stored.Prev.Device(ds[1].Identity.Mgmt.String()) == nil {
		t.Fatal("source history disappeared")
	}
}
