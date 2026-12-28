package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestSelectiveDimensionsReuseAndReplay(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	d := f.parent.Ledger.Devices()[0]
	at := time.Now().UTC().Add(-time.Minute)
	f.dial.at = at
	_, base, err := f.app.Refresh(ctx, f.parent, workflow.RefreshRequest{Devices: []*swtele.Device{d}, Dims: []evidence.Dimension{swtele.DimCPU}})
	if err != nil {
		t.Fatal(err)
	}
	target := base.Ledger.ByMgmt(d.Identity.Mgmt)
	f.dial.asked = nil
	f.dial.at = at.Add(time.Second * 30)
	f.dial.own = map[string]string{"display memory": "Mem: 1000 200 800 0 0 0 80%\n"}
	r := Resources{App: f.app, runtime: f.c}
	sel, err := device.ParseSelector(d.Identity.Mgmt.String())
	if err != nil {
		t.Fatal(err)
	}
	dims := []evidence.Dimension{swtele.DimCPU, swtele.DimMemory}
	plan, targets, err := r.DimensionPlan(ctx, base, dims, time.Hour, sel, device.Selector{})
	if err != nil || len(targets) != 1 || len(plan.Devices) != 1 || !slices.Equal(plan.Devices[0].Commands, []string{"display memory"}) || len(f.dial.asked) > 0 {
		t.Fatalf("unexpected plan: %+v err=%v", plan, err)
	}
	var raw capture.Capture
	f.app.CommitCollection = func(ctx context.Context, m *ledger.Manifest, devs []*swtele.Device) error {
		if len(m.Receipts) != 1 || len(devs) != 1 {
			return errors.New("scope changed")
		}
		if _, err := environment.MatchCommands(m.Receipts[0], raw); err != nil {
			return err
		}
		m.CollectionID = "swtele-proof"
		return nil
	}
	req := workflow.RefreshRequest{Devices: []*swtele.Device{target}, Dims: dims, MaxAge: time.Hour, Inventory: true,
		Events: workflow.CollectionEvents{Observe: func(c capture.Capture) error { raw = c; return nil }}}
	res, next, err := f.app.Refresh(ctx, base, req)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.dial.asked, []string{"display memory"}) || len(res.Current) != 1 || len(res.Partial) > 0 || len(res.Failed) > 0 || next.Manifest.CollectionID != "swtele-proof" {
		t.Fatalf("unexpected selective refresh: asked=%v refreshed=%v partial=%v failed=%v", f.dial.asked, res.Refreshed, res.Partial, res.Failed)
	}
	if got := res.Current[0].Acquisition[swtele.DimCPU]; got.Source != cache.SourceReused || !got.ObservedAt.Equal(at) {
		t.Fatalf("reused sample: %+v", got)
	}
	replay, err := f.app.Open(ctx, res.Batch, false)
	if err != nil || replay.Manifest.CollectionID != "swtele-proof" || replay.Ledger.Len() != base.Ledger.Len() {
		t.Fatalf("replay: %v", err)
	}
	req.Devices = []*swtele.Device{replay.Ledger.ByMgmt(target.Identity.Mgmt)}
	req.ExplicitDimensions = true
	req.Dims = []evidence.Dimension{swtele.DimCPU, "unsupported"}
	mixed, _, err := f.app.Refresh(ctx, replay, req)
	if err != nil || mixed.Batch != "" || len(mixed.Partial) != 1 || len(mixed.Receipts) != 1 || len(mixed.Receipts[0].Dimensions) != 2 || mixed.Receipts[0].Dimensions[1].Status != evidence.StatusUnsupported {
		t.Fatalf("partially unsupported cache hit: %v %v", mixed.Partial, err)
	}
}

func TestGuardPrecedesDeviceAccess(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	denied := errors.New("scope differs from plan")
	ctx := collection.WithTargetGuard(t.Context(), func(ids []device.Device) error { return denied })
	r := Resources{App: f.app, runtime: f.c}
	_, _, err := r.DimensionPlan(ctx, f.parent, []evidence.Dimension{swtele.DimCPU}, 0, device.Selector{}, device.Selector{})
	if !errors.Is(err, denied) {
		t.Fatalf("dimension plan: %v", err)
	}
	ids, err := f.c.Targets(device.Selector{}, f.parent.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = r.ReadRuntime(ctx, ids, []evidence.Dimension{swtele.DimCPU}, cache.ModeLive, time.Now, "")
	if !errors.Is(err, denied) || len(f.dial.opened) != 0 {
		t.Fatalf("live scope: %v", err)
	}
	_, _, err = f.app.Collect(ctx, device.Selector{}, nil, workflow.CollectionEvents{})
	if !errors.Is(err, denied) || len(f.dial.opened) != 0 {
		t.Fatalf("guard failed: %v %v", err, f.dial.opened)
	}
}

func TestExplicitUnsupportedDimensionReturnsReceipt(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	host := f.parent.Ledger.Devices()[0].Identity.Mgmt
	res, err := f.c.Refresh(t.Context(), []netip.Addr{host}, []evidence.Dimension{"unsupported"}, workflow.CollectionEvents{})
	if err == nil || len(f.dial.opened) > 0 || len(res.Receipts) != 1 || res.Receipts[0].Dimensions[0].Status != evidence.StatusUnsupported {
		t.Fatalf("unsupported: %v %v", res, err)
	}
}

func TestRuntimeDependencySelection(t *testing.T) {
	t.Parallel()
	got, err := collection.ResolveDimensions(Capabilities(), []evidence.Dimension{swtele.DimOptics, swtele.DimOptics})
	if err != nil || !slices.Equal(got, []evidence.Dimension{swtele.DimInterfaces, swtele.DimOptics}) {
		t.Fatalf("unexpected dimensions %v %v", got, err)
	}
}

func TestEndpointRetentionPrecedence(t *testing.T) {
	t.Parallel()
	cfg := Config{}
	if got := cfg.retention().EndpointDays; got != 90 {
		t.Fatal(got)
	}
	cfg.HistoryDays = 60
	if got := cfg.retention().EndpointDays; got != 60 {
		t.Fatal(got)
	}
	cfg.HistoryRetention.EndpointDays = 7
	if got := cfg.retention().EndpointDays; got != 7 {
		t.Fatal(got)
	}
}

func TestPreviewWidensPendingWhenParentRawMissing(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	d := f.parent.Ledger.Devices()[0]
	at := time.Now().UTC().Add(-time.Minute)
	f.dial.at = at
	_, base, err := f.app.Refresh(ctx, f.parent, workflow.RefreshRequest{Devices: []*swtele.Device{d}, Dims: []evidence.Dimension{swtele.DimCPU}})
	if err != nil {
		t.Fatal(err)
	}
	f.dial.at = at.Add(time.Second * 30)
	f.dial.asked = nil
	f.dial.own = map[string]string{"display memory": "Mem: 1000 200 800 0 0 0 80%\n"}
	f.c.raw, err = nsnap.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := Resources{App: f.app, runtime: f.c, Inventory: f.c.inv.Inventory}
	sel, err := device.ParseSelector(d.Identity.Mgmt.String())
	if err != nil {
		t.Fatal(err)
	}
	dims := []evidence.Dimension{swtele.DimCPU, swtele.DimMemory}
	plan, targets, err := r.DimensionPlan(ctx, base, dims, time.Hour, sel, device.Selector{})
	if err != nil || len(plan.Devices) != 1 {
		t.Fatal(err)
	}
	if row := plan.Devices[0]; len(row.Reused) != 0 || !slices.Equal(row.Pending, dims) || len(row.Commands) != 2 || len(f.dial.asked) != 0 {
		t.Fatalf("unverified or active preview: %+v", row)
	}
	req := workflow.RefreshRequest{Devices: targets, Dims: dims, MaxAge: time.Hour, Inventory: true, ExplicitDimensions: true}
	_, _, err = f.app.Refresh(ctx, base, req)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.Devices[0].Commands, f.dial.asked) {
		t.Fatal("preview and actual command list differ")
	}
}
