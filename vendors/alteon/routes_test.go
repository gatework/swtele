package alteon_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele/vendors/alteon"
)

func TestRouteDump(t *testing.T) {
	const body = `Status code: * - best
    Destination         Mask          Gateway        Type      Tag    Metr If
  --------------- --------------- --------------- --------- --------- ---- --
* 203.0.113.0     255.255.255.0   192.0.2.1       indirect  static         21
  203.0.113.0     255.255.255.0   192.0.2.2       indirect  static     17  22
* 192.0.2.55      255.255.255.255 192.0.2.55      direct    vip
* 198.51.100.255  255.255.255.255 198.51.100.255  broadcast broadcast      21
`
	for _, invalid := range []bool{false, true} {
		text := body
		if invalid {
			text = strings.Replace(text, "255.255.255.0", "255.0.255.0", 1)
		}
		d, err := alteon.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{{Command: "/info/l3/route/dump", Raw: text}}}, alteon.Options{})
		if err != nil || len(d.L3.Forwarding) != 1 {
			t.Fatalf("missing route dump: %v", err)
		}
		tab := d.L3.Forwarding[0]
		if invalid {
			if tab.Coverage != evidence.StatusPartial {
				t.Fatalf("bad netmask: %+v", tab)
			}
			continue
		}
		e := tab.Entries
		if tab.Coverage != evidence.StatusComplete || len(e) != 4 || e[0].NextHops[0].Interface != "IF21" || e[1].Selected.Or(true) || e[1].NextHops[0].Metric.Or(0) != 17 || e[0].NextHops[0].Metric.OK || e[2].NextHops[0].Action != "local" || e[2].NextHops[0].Interface != "" || e[3].NextHops[0].Action != "broadcast" {
			t.Fatalf("entries = %+v", tab)
		}
	}
}

func TestSVIInterfaceAndVLANAreIndependent(t *testing.T) {
	d, err := alteon.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{{Command: "/info/l3/ip", Raw: "21: IP4 192.0.2.17 255.255.255.0 192.0.2.255, vlan 303, up"}}}, alteon.Options{})
	if err != nil {
		t.Fatal(err)
	}
	i := d.Interfaces.Get("IF21")
	if i == nil || i.VLANID.Or(0) != 303 || len(i.Addresses) != 1 || i.Addresses[0].Prefix.String() != "192.0.2.17/24" {
		t.Fatalf("interface = %+v", i)
	}
}
