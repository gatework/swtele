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
