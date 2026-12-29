package workflow

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

type scriptedRefresh struct {
	Refresher
	result CollectResult
	cancel context.CancelFunc
}

func (r scriptedRefresh) Source() Source { return &cancelingSource{} }
func (r scriptedRefresh) Dimensions(string) []evidence.Dimension {
	return []evidence.Dimension{swtele.DimCPU}
}
func (r scriptedRefresh) Refresh(context.Context, []netip.Addr, []evidence.Dimension, CollectionEvents) (CollectResult, error) {
	if r.cancel != nil {
		r.cancel()
	}
	return r.result, nil
}

func TestRefreshAccountsForEveryTarget(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0).UTC()
	fresh := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	fresh.Observe(swtele.DimCPU, evidence.StatusComplete)
	fresh.ObserveAcquisition(cache.DimensionReceipt{
		Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: at,
		Commands: []cache.CommandReceipt{{Command: "display cpu-usage", Source: cache.SourceCollected, ObservedAt: at, Digest: evidence.DigestString("synthetic")}},
	})
	stale := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	v := &View{Ledger: ledger.New("parent", at, []*swtele.Device{fresh, stale})}
	req := RefreshRequest{Devices: []*swtele.Device{fresh, stale}, Dims: []evidence.Dimension{swtele.DimCPU}, MaxAge: time.Minute, Inventory: true}
	for _, test := range []struct {
		name     string
		result   CollectResult
		cancel   bool
		protocol bool
	}{
		{"silent omission", CollectResult{}, false, false},
		{"reported failure", CollectResult{Failed: []string{"192.0.2.2"}}, false, false},
		{"cancel after refresh", CollectResult{}, true, false},
		{"unsolicited receipt", CollectResult{Receipts: []cache.Receipt{{Device: fresh.Identity}}}, false, true},
		{"duplicate receipt", CollectResult{Receipts: []cache.Receipt{{Device: stale.Identity}, {Device: stale.Identity}}}, false, true},
		{"unsolicited capture", CollectResult{Captures: []capture.Capture{{Host: fresh.Identity.Mgmt}}}, false, true},
		{"duplicate capture", CollectResult{Captures: []capture.Capture{{Host: stale.Identity.Mgmt}, {Host: stale.Identity.Mgmt}}}, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			provider := scriptedRefresh{result: test.result}
			if test.cancel {
				provider.cancel = cancel
			}
			app := App{Now: func() time.Time { return at }, Refresher: provider}
			res, out, err := app.Refresh(ctx, v, req)
			if out != v || res.Batch != "" {
				t.Fatal("unexpected publication")
			}
			switch {
			case test.protocol:
				if failure.Primary(err) != failure.CodeProtocol {
					t.Fatalf("untrusted response accepted: %v", err)
				}
			case test.cancel:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("lost cancellation: %v", err)
				}
			default:
				if err != nil || !slices.Equal(res.Failed, []string{"192.0.2.2"}) || !slices.Equal(res.Current, []*swtele.Device{fresh}) {
					t.Fatalf("failed=%v current=%d err=%v", res.Failed, len(res.Current), err)
				}
			}
		})
	}
}

func TestFallbackRemainsFallback(t *testing.T) {
	t.Parallel()
	dim := swtele.DimCPU
	prior := cache.DimensionReceipt{Dimension: dim, Source: cache.SourceFallback, Status: evidence.StatusComplete, Commands: []cache.CommandReceipt{{Command: "display cpu-usage", Source: cache.SourceFallback}}}
	for _, source := range []cache.Source{cache.SourceStored, cache.SourceReused} {
		if dr := observationFrom(prior, source); dr.Source != cache.SourceFallback || dr.Commands[0].Source != cache.SourceFallback {
			t.Errorf("fallback upgraded to %s", source)
		}
	}
	combined := capture.Capture{Outputs: []capture.Output{{Command: "display cpu-usage", RecordedAt: time.Now()}}}
	dr := sharedObservation(&swtele.Device{}, map[evidence.Dimension][]string{}, dim, prior, combined, capture.Capture{})
	if dr.Status.Complete() || dr.Commands[0].Source != cache.SourceFallback {
		t.Error("shared command admitted an old fallback")
	}
}

func TestUntrustedReceiptCannotAuthorizeCheck(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Now())
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	for _, tc := range []struct {
		name   string
		change func(*cache.Receipt)
	}{
		{"fallback", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Source = cache.SourceFallback }},
		{"failed", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Failure = failure.CodeTimeout }},
		{"duplicate dimension", func(r *cache.Receipt) { r.Dimensions = append(r.Dimensions, r.Dimensions[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rc := cache.Receipt{Device: d.Identity, Stored: true, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{{Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceCollected, Commands: []cache.CommandReceipt{{Command: "display cpu-usage", Source: cache.SourceCollected}}}}}
			v := &View{Manifest: ledger.Manifest{Receipts: []cache.Receipt{rc}}}
			if !observations(v).complete(d, swtele.DimCPU) {
				t.Fatal("check ignored the valid receipt")
			}
			tc.change(&v.Manifest.Receipts[0])
			if observations(v).complete(d, swtele.DimCPU) {
				t.Error("check trusted a contradictory receipt")
			}
		})
	}
	r := cache.Receipt{Device: d.Identity, Stored: true, Source: cache.SourceCollected}
	v := &View{Manifest: ledger.Manifest{Receipts: []cache.Receipt{r, r}}}
	if observations(v).complete(d, swtele.DimCPU) {
		t.Error("check trusted duplicate receipts")
	}
}

type cpuDecoder struct{ Decoder }

func (cpuDecoder) Decode(_ context.Context, id device.Device, c capture.Capture) (*swtele.Device, error) {
	d := swtele.New(id, c.RecordedAt())
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	return d, nil
}

func TestLiveRejectsContradictoryResponses(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0).UTC()
	id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "h3c"}
	d := swtele.New(id, at)
	for _, tc := range []struct {
		name string
		edit func(*CollectResult)
	}{
		{"unrequested receipt", func(cr *CollectResult) { cr.Receipts[0].Device.Mgmt = netip.MustParseAddr("192.0.2.6") }},
		{"another view", func(cr *CollectResult) { cr.Receipts[0].Device.Labels = map[string]string{"view": "other"} }},
		{"fallback", func(cr *CollectResult) { cr.Receipts[0].Source = cache.SourceFallback }},
		{"fallback dimension", func(cr *CollectResult) { cr.Receipts[0].Dimensions[0].Source = cache.SourceFallback }},
		{"cache hit", func(cr *CollectResult) { cr.Receipts[0].Source = cache.SourceReused }},
		{"cached dimension", func(cr *CollectResult) { cr.Receipts[0].Dimensions[0].Source = cache.SourceReused }},
		{"cached command", func(cr *CollectResult) {
			cr.Receipts[0].Dimensions[0].Commands = []cache.CommandReceipt{{Command: "display cpu-usage", Source: cache.SourceReused}}
		}},
		{"success and failure", func(cr *CollectResult) { cr.Failed = []string{id.Mgmt.String()} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cr := CollectResult{
				Captures: []capture.Capture{{Host: id.Mgmt, Outputs: []capture.Output{{Command: "display cpu-usage", RecordedAt: at}}}},
				Receipts: []cache.Receipt{{Device: id, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{
					{Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceCollected},
				}}},
			}
			tc.edit(&cr)
			app := App{Decoder: cpuDecoder{}, Refresher: scriptedRefresh{result: cr}}
			if got, err := app.Live(t.Context(), []*swtele.Device{d}, []evidence.Dimension{swtele.DimCPU}); err == nil || got != nil {
				t.Fatalf("unverified response used by live query: %v", err)
			}
		})
	}
}

func TestQueryRefreshLimitPrecedesDeviceSessions(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0).UTC()
	var devices []*swtele.Device
	for i := range MaxQueryRefresh + 1 {
		devices = append(devices, swtele.New(device.Device{Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}, at))
	}
	app := App{Now: func() time.Time { return at }, Refresher: scriptedRefresh{cancel: func() { t.Fatal("unexpected device session") }}}
	v := &View{Ledger: ledger.New("parent", at, devices)}
	req := RefreshRequest{Devices: devices, Dims: []evidence.Dimension{swtele.DimCPU}, Inventory: true}
	if res, got, err := app.Refresh(t.Context(), v, req); !errors.Is(err, ErrRefreshLimit) || res.Batch != "" || got != v {
		t.Fatalf("refresh: %+v %v", res, err)
	}
	if _, err := app.Live(t.Context(), devices, req.Dims); !errors.Is(err, ErrRefreshLimit) {
		t.Fatalf("live: %v", err)
	}
}

func TestReceiptConflictAtCommandOverridesMatchingSummary(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0).UTC()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Collect(swtele.DimCPU, at)
	rc := cache.Receipt{Device: d.Identity, Source: cache.SourceCollected, Identity: cache.IdentityMatched, Dimensions: []cache.DimensionReceipt{{
		Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: at,
		Commands: []cache.CommandReceipt{{Command: "display cpu-usage", Source: cache.SourceCollected, ObservedAt: at}},
	}}}
	h := d.Identity.Mgmt.String()
	m := ledger.Manifest{Devices: []string{h}, Receipts: []cache.Receipt{rc}}
	if !m.Round().Status(d, swtele.DimCPU).Complete() {
		t.Fatal("valid ledger data depends on snapshot or environment commit")
	}
	rc.Dimensions[0].Commands[0].Identity = cache.IdentityMismatch
	m.Receipts[0].Stored, m.Receipts[0].BatchStored = true, true
	if m.Round().HostGap(h) != "identity_mismatch" || admitsCapture(&rc, d) {
		t.Fatal("mismatched observation admitted")
	}
	f := cache.Freshness{Receipt: &rc}
	if accepted, complete := AcceptRuntime(&f, d, cache.ModeLive, at); accepted || complete || f.Failure != failure.CodeDrifted {
		t.Fatalf("live: %+v", f)
	}
}

type failedParentInput struct {
	Source
	err error
}

func (s failedParentInput) Load(context.Context, netip.Addr) (capture.Capture, error) {
	return capture.Capture{}, s.err
}

func TestUnreadableParentIsNotACacheMiss(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Now())
	if _, ok, err := (&App{}).parentInput(t.Context(), d, evidence.DigestString("input"), []Source{failedParentInput{err: ledger.ErrNoInput}}); ok || err != nil {
		t.Fatalf("cache miss: %v", err)
	}
	cause := errors.New("cache I/O error")
	app := App{OpenSource: func(string) (Source, error) { return nil, cause }}
	if _, err := app.parentSources("archive", &cancelingSource{}); !errors.Is(err, cause) || failure.Primary(err) != failure.CodeStorage {
		t.Fatalf("source open failure: %v", err)
	}
	if _, ok, err := app.parentInput(t.Context(), d, evidence.DigestString("input"), []Source{failedParentInput{err: cause}}); ok || !errors.Is(err, cause) || failure.Primary(err) != failure.CodeStorage {
		t.Fatalf("source read failure: %v", err)
	}
}
