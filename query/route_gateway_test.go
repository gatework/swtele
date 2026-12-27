package query_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func TestSubnetGatewaysUseInstalledDefaultAndResolveRecursiveChoices(t *testing.T) {
	t.Parallel()
	d := routeDevice("198.51.100.1")
	svi := d.Interfaces.Ensure("Vlan10")
	svi.VRF, svi.Kind = "blue", swtele.KindSVI
	connected := routeEntry("192.0.2.0/24", swtele.NextHop{Action: "connected", Interface: svi.Name})
	ip := netip.MustParseAddr
	gateway := func(address, name string) swtele.NextHop {
		return swtele.NextHop{Action: "via", Address: ip(address), Interface: name}
	}
	via := gateway("192.0.2.254", svi.Name)
	recursive := swtele.NextHop{Action: "recursive", Address: ip("192.0.2.253")}
	wrongVRF := gateway("192.0.2.251", svi.Name)
	wrongVRF.VRF = "other"
	active := routeEntry("0.0.0.0/0", via, recursive, via, wrongVRF, gateway("192.0.2.250", "Vlan20"),
		gateway("203.0.113.254", svi.Name), swtele.NextHop{Action: "recursive", Address: ip("192.0.2.252")})
	inactive := routeEntry("0.0.0.0/0", gateway("192.0.2.249", svi.Name))
	exception := routeEntry("192.0.2.252/32", swtele.NextHop{Action: "discard"})
	connected.Installed, active.Installed, exception.Installed = swtele.Some(true), swtele.Some(true), swtele.Some(true)
	inactive.Installed = swtele.Some(false)
	d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "blue", "ipv4", connected, inactive, active, exception)}
	c := routeContext(d)
	lookup := func(prefix string) query.RoutePrefixRow {
		return c.RoutePrefixes(c.Ledger.Devices(), netip.MustParsePrefix(prefix), "blue", time.Minute)[0]
	}
	row := lookup("192.0.2.0/24")
	if row.Source != "fib" || len(row.Gateways) != 2 {
		t.Fatalf("selected default choices: %+v", row)
	}
	for _, addr := range []netip.Addr{via.Address, recursive.Address} {
		if !slices.ContainsFunc(row.Gateways, func(g query.SubnetGateway) bool {
			return g.Address == addr && g.Interface == svi.Name && g.ARP.IsZero() && len(g.Owners) == 0
		}) {
			t.Fatalf("missing evidence for gateway %s: %+v", addr, row.Gateways)
		}
	}
	for _, prefix := range []string{"192.0.2.128/25", "192.0.2.1/32", "0.0.0.0/0"} {
		if got := lookup(prefix); len(got.Gateways) != 0 {
			t.Fatalf("borrowed gateways for %s: %+v", prefix, got.Gateways)
		}
	}
}

func TestSubnetGatewayBindsAddressAndMACInOneWindow(t *testing.T) {
	t.Parallel()
	a, b, other := routeDevice("198.51.100.1"), routeDevice("198.51.100.2"), routeDevice("198.51.100.3")
	svi := a.Interfaces.Ensure("Vlan10")
	svi.VRF, svi.Kind = "blue", swtele.KindSVI
	known := netip.MustParsePrefix("192.0.2.254/24")
	mac, wrong := swtele.MAC{2, 1, 2, 3, 4, 5}, swtele.MAC{2, 1, 2, 3, 4, 6}
	for _, d := range []*swtele.Device{a, b, other} {
		for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimAddresses, swtele.DimInterfaces} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, a.Observed)
		}
	}
	port := b.Interfaces.Ensure("Ethernet1/1")
	port.VRF, port.MAC, port.Addresses = "orange", mac, []swtele.IfAddr{{Prefix: known}}
	duplicate := other.Interfaces.Ensure("Ethernet1/2")
	duplicate.VRF, duplicate.MAC, duplicate.Addresses = "blue", wrong, port.Addresses
	arp := swtele.ARPEntry{IP: known.Addr(), Interface: svi.Name, MAC: mac, VRF: "blue", VLAN: 10}
	a.L3.ARP = []swtele.ARPEntry{arp}
	a.L3.Forwarding = []swtele.ForwardingTable{routeTable(a, "blue", "ipv4",
		routeEntry("192.0.2.0/24", swtele.NextHop{Action: "connected", Interface: svi.Name}),
		routeEntry("0.0.0.0/0", swtele.NextHop{Action: "via", Interface: svi.Name, Address: known.Addr()}),
	)}
	lookup := func() query.SubnetGateway {
		c := routeContext(a, b, other)
		row := c.RoutePrefixes([]*swtele.Device{a}, known.Masked(), "blue", time.Minute)[0]
		if len(row.Gateways) != 1 {
			t.Fatalf("missing reporting device's gateway: %+v", row)
		}
		return row.Gateways[0]
	}
	if g := lookup(); g.ARP != mac || len(g.Owners) != 1 || g.Owners[0].Mgmt != b.Identity.Mgmt || g.Owners[0].VRF != port.VRF {
		t.Fatalf("cross-VRF MAC match or same-VRF MAC mismatch mishandled: %+v", g)
	}
	port.VRF = "blue"
	if g := lookup(); len(g.Owners) != 1 || g.Owners[0].Mgmt != b.Identity.Mgmt {
		t.Fatalf("matching same-VRF owner: %+v", g)
	}
	port.VRF = "orange"
	// The default and ARP are within one minute, and so are the default and
	// remote MAC. The full set of evidence spans more than one minute.
	a.Collected[swtele.DimARP] = a.Observed.Add(-45 * time.Second)
	b.Collected[swtele.DimInterfaces] = b.Observed.Add(45 * time.Second)
	if g := lookup(); g.ARP != mac || len(g.Owners) != 0 {
		t.Fatalf("correlated cross-VRF owner from disjoint evidence: %+v", g)
	}
	b.Collected[swtele.DimInterfaces] = b.Observed
	a.Collected[swtele.DimARP] = a.Observed
	port.Addresses = nil
	if g := lookup(); g.ARP != mac || len(g.Owners) != 0 {
		t.Fatalf("MAC alone established gateway interface IP: %+v", g)
	}
	port.Addresses = []swtele.IfAddr{{Prefix: known}}
	arp.MAC = wrong
	a.L3.ARP = append(a.L3.ARP, arp)
	g := lookup()
	if !g.ARP.IsZero() || len(g.Owners) != 0 || g.Address != known.Addr() {
		t.Fatalf("conflicting ARP must preserve just the gateway choice: %+v", g)
	}
}
