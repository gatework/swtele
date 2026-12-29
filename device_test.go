package swtele_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestSameObservationMatchesDeviceKey(t *testing.T) {
	t.Parallel()
	id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "h3c", Labels: map[string]string{"view": "red"}}
	if (*swtele.Device)(nil).SameObservation(id) {
		t.Fatal("a missing device supplied evidence")
	}
	d := swtele.New(id, time.Time{})
	for name, edit := range map[string]func(*device.Device){
		"identical":         func(*device.Device) {},
		"attribute changes": func(other *device.Device) { other.Name, other.Site, other.Labels["role"] = "renamed", "west", "access" },
		"default id":        func(other *device.Device) { other.ID = " " + id.Mgmt.String() + " " },
		"different id":      func(other *device.Device) { other.ID = "replacement" },
		"mapped":            func(other *device.Device) { other.Mgmt = netip.MustParseAddr("::ffff:192.0.2.5") },
		"moved":             func(other *device.Device) { other.Mgmt = netip.MustParseAddr("192.0.2.6") },
		"padded platform":   func(other *device.Device) { other.Platform = " h3c " },
		"platform":          func(other *device.Device) { other.Platform = "nxos" },
		"no view":           func(other *device.Device) { other.Labels = nil },
		"different view":    func(other *device.Device) { other.Labels["view"] = "blue" },
	} {
		other := id.Clone()
		edit(&other)
		if d.SameObservation(other) != (swtele.ObservationKey(id) == swtele.ObservationKey(other)) {
			t.Errorf("%s: result disagrees with the canonical key", name)
		}
	}
}

func TestDeviceOwnsObservationIdentityAndCommands(t *testing.T) {
	t.Parallel()
	id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.5"), Labels: map[string]string{"view": "red"}}
	key := swtele.ObservationKey(id)
	d := swtele.New(id, time.Unix(1, 0))
	id.Labels["view"] = "blue"
	if swtele.ObservationKey(d.Identity) != key || d.SameObservation(id) {
		t.Error("editing inventory labels changed an existing observation")
	}
	dr := cache.DimensionReceipt{Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Commands: []cache.CommandReceipt{{Source: cache.SourceCollected}}}
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.ObserveAcquisition(dr)
	dr.Commands[0].Source = cache.SourceFallback
	if d.Acquisition[swtele.DimCPU].Commands[0].Source != cache.SourceCollected {
		t.Error("editing the transport receipt changed the recorded observation")
	}
}
