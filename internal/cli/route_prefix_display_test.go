package cli

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func displayPrefixRow(device, vrf string, prefix netip.Prefix, protocol swtele.Protocol, hops ...swtele.NextHop) query.RoutePrefixRow {
	r := query.RoutePrefixRow{Device: device, VRF: vrf, Source: "rib", Covering: &query.RoutePrefixEntry{Prefix: prefix}}
	for _, hop := range hops {
		r.Covering.Choices = append(r.Covering.Choices, query.RoutePrefixChoice{Protocol: protocol, NextHop: hop, LogicalPort: hop.Interface})
	}
	return r
}

func renderTestPrefix(t *testing.T, target netip.Prefix, rows []query.RoutePrefixRow, oneDevice bool) string {
	t.Helper()
	var text strings.Builder
	if err := writePrefixMatches(&text, target, rows, oneDevice, "fixture", &deviceRouteOutput{}); err != nil {
		t.Fatal(err)
	}
	return text.String()
}

func TestPrefixDisplayShowsGatewayActualVRFAndLearnedECMP(t *testing.T) {
	t.Parallel()
	target := netip.MustParsePrefix("203.0.113.0/24")
	gw := query.SubnetGateway{Address: netip.MustParseAddr("203.0.113.1"), Owners: []query.RouteOwner{
		{Device: "core", Mgmt: netip.MustParseAddr("192.0.2.250"), VRF: "blue", Interface: "Vlan20"},
	}}
	direct := swtele.NextHop{Action: "connected", Interface: "mgmt0"}
	var rows []query.RoutePrefixRow
	for i := range 48 {
		r := displayPrefixRow(fmt.Sprintf("access-%d", i), "management", target, "direct", direct)
		r.Mgmt = netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))
		r.Gateways = []query.SubnetGateway{gw}
		rows = append(rows, r)
	}
	wrong := displayPrefixRow("core", "other", target, "direct", direct)
	wrong.Mgmt = gw.Owners[0].Mgmt
	owner := displayPrefixRow("core", "blue", target, "direct", swtele.NextHop{Action: "connected", Interface: "Vlan20"})
	owner.Mgmt = gw.Owners[0].Mgmt
	via, alt := netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("198.51.100.3")
	learned := displayPrefixRow("edge-bgp", "transit", target, "bgp",
		swtele.NextHop{Action: "via", Address: via, Interface: "Ethernet1"},
		swtele.NextHop{Action: "via", Address: alt, Interface: "Ethernet2"})
	static := displayPrefixRow("firewall", "blue", target, "static", swtele.NextHop{Action: "discard"})
	rows = append(rows, learned, wrong, static, owner)
	observed := time.Unix(1700000000, 0).UTC()
	rows[len(rows)-1].ObservedAt = observed
	var restored []deviceRouteTable
	out := &deviceRouteOutput{restore: func(table *deviceRouteTable) { restored = append(restored, *table) }}
	var buf strings.Builder
	if err := writePrefixMatches(&buf, target, rows, false, "fixture", out); err != nil {
		t.Fatal(err)
	}
	if len(restored) != 3 || restored[0].Mgmt != owner.Mgmt || restored[0].VRF != owner.VRF || restored[0].ObservedAt != observed {
		t.Fatalf("historical field restoration scope: %+v", restored)
	}
	text := buf.String()
	for _, want := range []string{"52 张路由表", "网关 " + gw.Address.String() + "（48 台设备采用）", "core", "blue", "Vlan20", "edge-bgp", via.String(), alt.String(), "firewall", "49 张直连路由表", "--detail"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "access-") || strings.Contains(text, "mgmt0") || strings.Contains(text, "other") || strings.Index(text, "core") > strings.Index(text, "edge-bgp") {
		t.Fatalf("gateway representative lost device/VRF identity:\n%s", text)
	}
}

func TestPrefixDisplayLimitsUnconfirmedRepresentatives(t *testing.T) {
	t.Parallel()
	target := netip.MustParsePrefix("203.0.113.0/24")
	row := displayPrefixRow("leaf", "management", target, "direct", swtele.NextHop{Action: "connected", Interface: "mgmt0"})
	next := netip.MustParseAddr("203.0.113.1")
	row.Gateways = []query.SubnetGateway{{Address: next}}
	other := row
	other.Device = "another-leaf"
	text := renderTestPrefix(t, target, []query.RoutePrefixRow{row, other}, false)
	if !strings.Contains(text, "采用网关 "+next.String()) || !strings.Contains(text, "1 张直连路由表") || strings.Contains(text, other.Device) {
		t.Fatalf("unconfirmed gateway presentation:\n%s", text)
	}
}

func TestPrefixDisplaySelectedDeviceKeepsAllScopesAndECMP(t *testing.T) {
	t.Parallel()
	target := netip.MustParsePrefix("203.0.113.0/24")
	entry := displayPrefixRow("router", "blue", target, "static", swtele.NextHop{Action: "discard"})
	cover := displayPrefixRow("router", "green", netip.MustParsePrefix("0.0.0.0/0"), "ospf")
	for i := range 5 {
		cover.Covering.Choices = append(cover.Covering.Choices, query.RoutePrefixChoice{Protocol: "ospf", NextHop: swtele.NextHop{
			Action: "via", Interface: "Ethernet1", Address: netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+1)),
		}})
	}
	text := renderTestPrefix(t, target, []query.RoutePrefixRow{entry, cover}, true)
	for _, want := range []string{"blue", "green", cover.Covering.Prefix.String(), "198.51.100.1", "198.51.100.5"} {
		if !strings.Contains(text, want) {
			t.Errorf("single device missing %q in\n%s", want, text)
		}
	}
}

func TestPrefixDisplayDistinguishesSplitFromWholeNetworkRoutes(t *testing.T) {
	t.Parallel()
	target := netip.MustParsePrefix("203.0.113.0/24")
	r := query.RoutePrefixRow{Device: "split-router", VRF: "blue", Status: "more_specific", MoreSpecificCoverage: "full"}
	for _, subnet := range []string{"203.0.113.0/25", "203.0.113.128/25"} {
		child := displayPrefixRow(r.Device, r.VRF, netip.MustParsePrefix(subnet), "static", swtele.NextHop{Action: "discard"})
		r.MoreSpecific = append(r.MoreSpecific, *child.Covering)
	}
	text := renderTestPrefix(t, target, []query.RoutePrefixRow{r}, false)
	for _, want := range []string{"仅有更具体路由", "203.0.113.0/25", "203.0.113.128/25", "子前缀覆盖全部网段"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "精确命中") {
		t.Fatalf("children reported as exact prefix:\n%s", text)
	}
	def := displayPrefixRow("default-only", "blue", netip.MustParsePrefix("0.0.0.0/0"), "static", swtele.NextHop{Action: "discard"})
	text = renderTestPrefix(t, target, []query.RoutePrefixRow{def, r}, false)
	if !strings.Contains(text, def.Device) || !strings.Contains(text, r.Device) {
		t.Fatalf("default masked split prefixes:\n%s", text)
	}
}
