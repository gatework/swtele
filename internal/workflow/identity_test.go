package workflow

import (
	"context"
	"net/netip"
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

type captureDecoder struct{ Decoder }

func (captureDecoder) Decode(_ context.Context, id device.Device, c capture.Capture) (*swtele.Device, error) {
	return swtele.New(id, c.RecordedAt()), nil
}

func TestDecodeKeepsCaptureIdentity(t *testing.T) {
	t.Parallel()
	id := device.Device{ID: "switch", Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "h3c", Labels: map[string]string{"view": "red"}}
	parent := swtele.New(id, time.Now())
	app := App{Decoder: captureDecoder{}}
	for _, tc := range []struct {
		key   string
		valid bool
	}{
		{"", true}, // legacy imports can omit the identity
		{swtele.ObservationKey(id), true},
		{cache.DeviceKey(id, "blue"), false},
	} {
		c := capture.Capture{Host: id.Mgmt, DeviceKey: tc.key, Outputs: []capture.Output{{Command: "display version", RecordedAt: time.Now()}}}
		r := app.decodeCapture(t.Context(), c, nil, parent)
		if (r.err == nil) != tc.valid || (r.dev != nil) != tc.valid {
			t.Fatalf("valid=%t: decoded=%t, err=%v", tc.valid, r.dev != nil, r.err)
		}
	}
}

func TestRefreshRejectsUnusableEvidence(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	id := device.Device{ID: "switch", Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "h3c"}
	dims := []evidence.Dimension{swtele.DimCPU}
	for _, tc := range []struct {
		name string
		edit func(*cache.Receipt)
	}{
		{"receipt for another view", func(r *cache.Receipt) { r.Device.Labels = map[string]string{"view": "blue"} }},
		{"fallback dimension", func(r *cache.Receipt) { r.Dimensions[0].Source = cache.SourceFallback }},
		{"fallback command", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Source = cache.SourceFallback }},
		{"empty commands", func(r *cache.Receipt) { r.Dimensions[0].Commands = nil }},
		{"unknown source", func(r *cache.Receipt) { r.Dimensions[0].Source = "" }},
		{"unnamed command", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Command = "" }},
		{"inconsistent clock", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].ObservedAt = at.Add(-time.Second) }},
		{"broken digest", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Digest = "not-a-digest" }},
		{"oldest command expired", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].ObservedAt = at.Add(-time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := swtele.New(id, at)
			d.Observe(swtele.DimCPU, evidence.StatusComplete)
			r := cache.Receipt{Device: id, Stored: true, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{{
				Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: at,
				Commands: []cache.CommandReceipt{{Command: "display cpu-usage", Source: cache.SourceCollected, ObservedAt: at, Digest: evidence.DigestString("synthetic")}},
			}}}
			tc.edit(&r)
			d.ObserveAcquisition(r.Dimensions[0])
			v := &View{Manifest: ledger.Manifest{Receipts: []cache.Receipt{r}}}
			app := App{Now: func() time.Time { return at }}
			req := RefreshRequest{Devices: []*swtele.Device{d}, Dims: dims, MaxAge: time.Minute}
			var res RefreshResult
			if len(app.staleDevices(v, req, &res)) != 1 || len(res.Current) != 0 {
				t.Fatal("unverified observation accepted as a fresh cache hit")
			}
		})
	}
}

func TestImportedModelIsNotCommandEvidence(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	host := netip.MustParseAddr("192.0.2.5")
	d := swtele.New(device.Device{Mgmt: host}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Collect(swtele.DimCPU, at)
	v := &View{Manifest: ledger.Manifest{Inputs: map[string]evidence.Digest{host.String(): evidence.DigestString("import")}}}
	app := App{Now: func() time.Time { return at }}
	req := RefreshRequest{Devices: []*swtele.Device{d}, Dims: []evidence.Dimension{swtele.DimCPU}, MaxAge: time.Minute}
	if len(app.pendingDimensions(v, req)) != 0 {
		t.Fatal("imported model cannot be reused for an analysis query")
	}
	req.ExplicitDimensions = true
	pending, err := app.PendingDimensions(t.Context(), v, req.Devices, req.Dims, req.MaxAge, nil)
	if err != nil || len(app.pendingDimensions(v, req)[host]) != 1 || len(pending[host]) != 1 {
		t.Fatal("explicit collection or preview reused a model without command witnesses")
	}
}

func TestRuntimeRejectsForeignView(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	id := device.Device{ID: "switch", Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "h3c", Labels: map[string]string{"view": "red"}}
	other := id
	other.Labels = map[string]string{"view": "blue"}
	for _, tc := range []struct {
		name             string
		receipt, decoded device.Device
	}{
		{"receipt", other, id},
		{"decoded", id, other},
		{"target", other, other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := swtele.New(tc.decoded, at)
			d.Observe(swtele.DimCPU, evidence.StatusComplete)
			dr := cache.DimensionReceipt{Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: at}
			r := cache.Receipt{Device: tc.receipt, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{dr}}
			f := cache.Freshness{Device: id, Receipt: &r, Refreshed: true}
			if accepted, complete := AcceptRuntime(&f, d, cache.ModeLive, at); accepted || complete || f.Failure != failure.CodeDrifted || f.Refreshed || len(d.Acquisition) != 0 {
				t.Fatalf("foreign view: accepted=%v complete=%v failure=%v refreshed=%v", accepted, complete, f.Failure, f.Refreshed)
			}
		})
	}
}
