package ledger_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestRoundOnlyDerivesIntentFromMatchingGuardedBackup(t *testing.T) {
	t.Parallel()
	const dim = swtele.DimConfigBackup
	start := time.Unix(100, 0).UTC()
	end := start.Add(time.Second)
	for _, tc := range []struct {
		name string
		edit func(*swtele.Device, *cache.Receipt)
		want evidence.Status
	}{
		{"guarded", nil, evidence.StatusComplete},
		{"legacy with proof", func(d *swtele.Device, _ *cache.Receipt) { d.Config.Source = "backup" }, evidence.StatusComplete},
		{"other generation", func(d *swtele.Device, _ *cache.Receipt) { d.Backup.DeviceKey = "old" }, evidence.StatusFailed},
		{"other clock", func(d *swtele.Device, _ *cache.Receipt) { d.Config.At = start }, evidence.StatusFailed},
		{"external override", func(d *swtele.Device, _ *cache.Receipt) { d.Config.Source = ledger.ConfigSourceExternal }, evidence.StatusFailed},
		{"different command", func(_ *swtele.Device, rc *cache.Receipt) {
			rc.Dimensions[0].Commands[0].Digest = evidence.DigestString("other")
		}, evidence.StatusFailed},
		{"incomplete intent", func(d *swtele.Device, _ *cache.Receipt) {
			d.Observe(swtele.DimConfig, evidence.StatusPartial)
		}, evidence.StatusPartial},
		{"unsupported syntax", func(d *swtele.Device, _ *cache.Receipt) {
			d.Config = nil
			d.Observe(swtele.DimConfig, evidence.StatusUnsupported)
		}, evidence.StatusUnsupported},
		{"duplicate receipt", func(_ *swtele.Device, rc *cache.Receipt) {
			rc.Dimensions = append(rc.Dimensions, rc.Dimensions[0])
		}, evidence.StatusNotRequested},
		{"fallback", func(_ *swtele.Device, rc *cache.Receipt) { rc.Source = cache.SourceFallback }, evidence.StatusNotRequested},
		{"failed backup", func(_ *swtele.Device, rc *cache.Receipt) { rc.Dimensions[0].Status = evidence.StatusFailed }, evidence.StatusNotRequested},
		{"inherited", func(_ *swtele.Device, rc *cache.Receipt) { rc.Dimensions = nil }, evidence.StatusNotRequested},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			id := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.9")}
			d := swtele.New(id, end)
			d.Backup = &swtele.ConfigurationBackup{DeviceKey: swtele.ObservationKey(id), At: end, Bytes: 4, Digest: evidence.DigestString("data"), Procedure: evidence.DigestString("procedure")}
			d.Config = &swtele.DeviceConfig{Source: ledger.ConfigSourceNative, TimeBasis: "observed", At: end}
			d.Observe(dim, evidence.StatusComplete)
			d.Observe(swtele.DimConfig, evidence.StatusComplete)
			d.Collect(swtele.DimConfig, end)
			guarded := cache.SummarizeCommands(dim, []cache.CommandReceipt{
				{Command: "guard", ObservedAt: start, Source: cache.SourceCollected, Digest: evidence.DigestString("guard")},
				{Command: "read", ObservedAt: end, Source: cache.SourceCollected, Digest: evidence.DigestString("data")},
			})
			d.ObserveAcquisition(guarded)
			rc := cache.Receipt{Device: id, Dimensions: []cache.DimensionReceipt{guarded}, Source: cache.SourceCollected}
			if tc.edit != nil {
				tc.edit(d, &rc)
			}
			m := ledger.Manifest{Refreshed: &ledger.Refreshed{Hosts: []string{id.Mgmt.String()}, Dims: []evidence.Dimension{dim}}, Receipts: []cache.Receipt{rc}}
			r := m.Round()
			if got, all := r.Status(d, swtele.DimConfig), r.Coverage(d).Status(swtele.DimConfig); got != tc.want || all != tc.want {
				t.Fatalf("single=%s projection=%s want=%s", got, all, tc.want)
			}
		})
	}
}
