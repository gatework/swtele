package swtele_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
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
