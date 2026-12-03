package cli

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func TestRouteSummaryKeepsOwnershipAndForwardingDistinct(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("203.0.113.8")
	mgmt := netip.MustParseAddr("192.0.2.1")
	address := netip.PrefixFrom(ip, 24)
	row := query.RouteRow{Mgmt: mgmt, Prefix: netip.PrefixFrom(ip, 32), Status: "matched", Source: "fib", LogicalPort: "mgmt0",
		NextHop: swtele.NextHop{Action: "local"}, Egress: &query.RouteEgress{Addresses: []netip.Prefix{address}}}
	scope := query.RouteScopeMatch{VRF: "management",
		Interfaces: []query.RouteOwner{{Device: "leaf", Mgmt: mgmt, Interface: "mgmt0", Address: address}},
		Devices:    []query.RouteDeviceMatch{{Device: "leaf", Mgmt: mgmt, Choices: []query.RouteRow{row}}},
	}
	result := query.RouteMatches{Destination: ip, Scopes: []query.RouteScopeMatch{scope, {VRF: "other", Deferred: true}}}
	var out bytes.Buffer
	if err := writeRouteMatches(&out, result, "fixture", &deviceRouteOutput{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	for _, want := range []string{"leaf", "mgmt0", address.String(), "management", "FIB"} {
		if !strings.Contains(lines[0], want) {
			t.Fatalf("first line missing %s: %s", want, &out)
		}
	}
	if len(lines) < 3 || strings.Join(strings.Fields(lines[1]), " ") != "Destination/Mask Proto Pre Cost NextHop Interface" ||
		!strings.Contains(lines[2], row.Prefix.String()) || !strings.Contains(lines[2], "本机接收") {
		t.Fatalf("missing device route table: %s", &out)
	}
	result.Scopes[0].Devices[0].Choices[0].NextHop.Action = "discard"
	out.Reset()
	if err := writeRouteMatches(&out, result, "fixture", &deviceRouteOutput{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "本机接收") || !strings.Contains(out.String(), "丢弃") || !strings.Contains(out.String(), address.String()) {
		t.Fatalf("ownership overrode the selected route: %s", &out)
	}
}

func TestDeviceRouteColumnsKeepEqualCostPathsTogether(t *testing.T) {
	t.Parallel()
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	observed := func(ip, port string, cost uint64) deviceRoutePath {
		hop := swtele.NextHop{Action: "via", Address: netip.MustParseAddr(ip), Interface: "Ten-GigabitEthernet1/0/1",
			Reported:   swtele.ReportedRouteFields{Protocol: "O_ASE1", NextHop: ip, Interface: port},
			Preference: swtele.Some(uint64(150)), Metric: swtele.Some(cost)}
		return deviceRoutePath{Prefix: prefix, NextHop: hop, Protocol: swtele.ProtoOSPF}
	}
	a := observed("192.0.2.1", "XGE1/0/1", 25)
	b := observed("192.0.2.2", "XGE2/0/1", 25)
	c := observed("192.0.2.3", "XGE3/0/1", 26)
	table := deviceRouteTable{Device: "core", VRF: "default", Source: "rib", Paths: []deviceRoutePath{a, b, c}}
	out := &deviceRouteOutput{}
	table.write(out)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 || !strings.Contains(lines[0], "Destinations: 1  Routes: 3") ||
		strings.Join(strings.Fields(lines[2]), " ") != "203.0.113.0/24 O_ASE1 150 25 192.0.2.1 XGE1/0/1" ||
		strings.Join(strings.Fields(lines[3]), " ") != "192.0.2.2 XGE2/0/1" ||
		strings.Join(strings.Fields(lines[4]), " ") != "O_ASE1 150 26 192.0.2.3 XGE3/0/1" ||
		strings.Index(lines[2], "192.0.2.1") != strings.Index(lines[3], "192.0.2.2") {
		t.Fatal(out.String())
	}
	d := deviceRoutePath{Prefix: prefix, Protocol: "connected", NextHop: swtele.NextHop{Action: "connected", Interface: "Vlan8", Reported: swtele.ReportedRouteFields{NextHop: "127.0.0.1"}}}
	got := d.columns()
	if got[2] != "-" || got[3] != "-" || got[4] != "127.0.0.1" || d.NextHop.Address.IsValid() {
		t.Fatal(got)
	}
}
