package comware_test

import (
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/comware"
)

func TestDecodeHybridVLANs(t *testing.T) {
	t.Parallel()
	const body = `GigabitEthernet1/0/1
Port link-type: Hybrid
 Tagged VLANs: 10-12
               21
 Untagged VLANs: 1(default vlan), 20
GigabitEthernet1/0/2
Port link-type: Trunk
 VLAN permitted: None
GigabitEthernet1/0/3
Port link-type: Trunk
 VLAN Passing: 10
GigabitEthernet1/0/4
Port link-type: Trunk
 VLAN permitted: 10-12
 Tagged VLANs: 10-12
 Untagged VLANs: 20
GigabitEthernet1/0/5
Port link-type: Hybrid
 Untagged VLANs: 20
 Tagged VLANs: 10-12
 VLAN Permitted: None
GigabitEthernet1/0/6
Port link-type: Hybrid
 Untagged VLANs: 20
GigabitEthernet1/0/7
Port link-type: Hybrid
 Tagged VLANs: 10-12
`
	c := capture.Capture{Outputs: []capture.Output{out("display interface", body)}}
	d, err := comware.Decode(t.Context(), device.Device{}, c, comware.Options{})
	if err != nil {
		t.Fatal(err)
	}
	switching := func(name string) *swtele.Switchport {
		t.Helper()
		i := d.Interfaces.Get(name)
		if i == nil || i.Switching == nil {
			t.Fatalf("missing switchport %s", name)
		}
		return i.Switching
	}
	port := switching("GE1/0/1")
	if port.Allowed == nil || port.Allowed.Compact() != "1,10-12,20-21" || port.Untagged == nil || port.Untagged.Compact() != "1,20" {
		t.Errorf("hybrid VLANs = %+v", port)
	}
	if got := switching("GE1/0/2").Allowed; got == nil || !got.IsEmpty() {
		t.Errorf("explicit None = %v, want known empty set", got)
	}
	if got := switching("GE1/0/3").Allowed; got != nil {
		t.Errorf("passing VLANs gave permitted set %v", got)
	}
	for _, tc := range []struct{ name, allowed string }{
		{"GE1/0/4", "10-12"},
		{"GE1/0/5", ""},
		{"GE1/0/6", "20"},
	} {
		p := switching(tc.name)
		if p.Allowed == nil || p.Allowed.Compact() != tc.allowed {
			t.Errorf("%s allowed = %v, want %q", tc.name, p.Allowed, tc.allowed)
		}
		if p.Untagged == nil || p.Untagged.Compact() != "20" || p.Allowed == p.Untagged {
			t.Errorf("%s untagged = %v, want independent set containing 20", tc.name, p.Untagged)
		}
	}
	if p := switching("GE1/0/7"); p.Allowed == nil || p.Allowed.Compact() != "10-12" || p.Untagged != nil {
		t.Errorf("tagged VLANs only = %+v", p)
	}
}
