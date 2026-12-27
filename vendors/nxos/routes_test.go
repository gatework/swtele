package nxos_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele/vendors/nxos"
)

func TestVRFRoutes(t *testing.T) {
	const body = `IP Route Table for VRF "default"
'*' denotes best ucast next-hop
'**' denotes best mcast next-hop
'[x/y]' denotes [preference/metric]
'%<string>' in via output denotes VRF <string>
198.51.100.0/24, ubest/mbest: 2/0
    *via 192.0.2.1, Eth1/1, [110/40], 19h00m, ospf-7, intra
    *via 192.0.2.2, Eth1/2, [110/43], 19h00m, ospf-7, intra
     via 192.0.2.3, Eth1/3, [120/40], 19h00m, rip
IP Route Table for VRF "tenant"
198.51.100.0/24, ubest/mbest: 1/0
    *via 192.0.2.1%default, [200/0], 3w1d, bgp-65001, internal, tag 65001, segid: 10001 tunnelid: 0xc0000201 encap: VXLAN
`
	raw := out("show ip route vrf all", body)
	raw.RecordedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	d, err := nxos.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{raw}}, nxos.Options{})
	if err != nil || len(d.L3.Forwarding) != 2 {
		t.Fatalf("tables missing: %v", err)
	}
	a, b := d.L3.Forwarding[0], d.L3.Forwarding[1]
	if a.Coverage != evidence.StatusComplete || a.VRF != "" || len(a.Entries) != 1 || len(a.Entries[0].NextHops) != 2 || a.Entries[0].NextHops[1].Interface != "Ethernet1/2" || a.Entries[0].NextHops[1].Metric.Or(0) != 43 || a.Entries[0].NextHops[0].Preference.Or(0) != 110 {
		t.Fatalf("default VRF: %+v", a)
	}
	if b.Coverage != evidence.StatusComplete || b.VRF != "tenant" || len(b.Entries) != 1 || b.Entries[0].NextHops[0].Action != "encap" || b.Entries[0].NextHops[0].VRF != "default" {
		t.Fatalf("tenant VRF: %+v", b)
	}
}

func TestIPv6VRFRoutes(t *testing.T) {
	const body = `IPv6 Routing Table for VRF "blue"
2001:db8:1::/64, ubest/mbest: 1/0
    *via fe80::1, Eth1/1, [110/40], 19h00m, ospf-7, intra
`
	raw := out("show ipv6 route vrf all", body)
	d, err := nxos.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{raw}}, nxos.Options{})
	if err != nil || len(d.L3.Forwarding) != 1 {
		t.Fatalf("missing table: %v", err)
	}
	a := d.L3.Forwarding[0]
	if a.VRF != "blue" || a.Family != "ipv6" || len(a.Entries) != 1 || a.Entries[0].NextHops[0].Address.String() != "fe80::1" || a.Coverage != evidence.StatusComplete {
		t.Fatalf("table = %+v", a)
	}
}

func TestBestUnicastMarkerOverridesEqualPreferenceAlternatives(t *testing.T) {
	t.Parallel()
	const body = `IP Route Table for VRF "blue"
'*' denotes best ucast next-hop
'**' denotes best mcast next-hop
'[x/y]' denotes [preference/metric]
203.0.113.0/24, ubest/mbest: 2/1
   *via 192.0.2.1, Eth1/1, [110/20], 1d00h, ospf-10, intra
   *via 192.0.2.2, Eth1/2, [110/20], 1d00h, ospf-10, intra
    via 192.0.2.3, Eth1/3, [110/0], 1d00h, static
  **via 192.0.2.4, Eth1/4, [110/1], 1d00h, ospf-10, intra
`
	raw := out("show ip route vrf all", body)
	d, err := nxos.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{raw}}, nxos.Options{})
	if err != nil {
		t.Fatal(err)
	}
	table := d.L3.Table("blue", "ipv4")
	if table == nil {
		t.Fatal("missing VRF")
	}
	entries, source := table.LongestMatch(netip.MustParseAddr("203.0.113.8"))
	if source != "rib" || len(entries) != 1 || entries[0].Protocol != "ospf" || len(entries[0].NextHops) != 2 || entries[0].NextHops[0].Address.String() != "192.0.2.1" || entries[0].NextHops[1].Address.String() != "192.0.2.2" {
		t.Fatalf("unicast decision: %+v", entries)
	}
}
