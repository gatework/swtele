package query_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestEndpointAttachesOnlyObservedConnectedSubnets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, dest, address string
		change              func(*swtele.Device)
		want                bool
	}{
		{"direct", "203.0.113.62", "203.0.113.254/24", nil, true},
		{"point to point", "203.0.113.0", "203.0.113.1/31", nil, true},
		{"IPv6", "2001:db8::62", "2001:db8::1/64", nil, true},
		{"network address", "203.0.113.0", "203.0.113.254/24", nil, false},
		{"broadcast", "203.0.113.255", "203.0.113.254/24", nil, false},
		{"stale addresses", "203.0.113.62", "203.0.113.254/24", func(d *swtele.Device) {
			d.Collected[swtele.DimAddresses] = d.Observed.Add(-time.Hour)
		}, false},
		{"different interface VRF", "203.0.113.62", "203.0.113.254/24", func(d *swtele.Device) {
			d.Interfaces.Get("Vlan110").VRF = "red"
		}, false},
		{"candidate", "203.0.113.62", "203.0.113.254/24", func(d *swtele.Device) {
			e := &d.L3.Forwarding[0].Entries[0]
			e.Selected, e.Candidate = swtele.Opt[bool]{}, true
		}, false},
		{"interface-only static", "203.0.113.62", "203.0.113.254/24", func(d *swtele.Device) {
			d.L3.Forwarding[0].Entries[0].Protocol = swtele.ProtoStatic
		}, false},
		{"different egress", "203.0.113.62", "203.0.113.254/24", func(d *swtele.Device) {
			d.L3.Forwarding[0].Entries[0].NextHops[0].Interface = "Vlan111"
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ip, addr := netip.MustParseAddr(tc.dest), netip.MustParsePrefix(tc.address)
			d := routeDevice("192.0.2.1")
			d.Collect(swtele.DimAddresses, d.Observed)
			d.Observe(swtele.DimAddresses, evidence.StatusComplete)
			port := d.Interfaces.Ensure("Vlan110")
			port.VRF, port.Kind = "blue", swtele.KindSVI
			port.Addresses = []swtele.IfAddr{{Prefix: addr}, {Prefix: addr}}
			e := routeEntry(addr.Masked().String(), swtele.NextHop{Action: "connected", Interface: port.Name})
			e.Protocol = "connected"
			d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "blue", swtele.RouteFamily(ip), e)}
			if tc.change != nil {
				tc.change(d)
			}
			ctx := routeContext(d)
			m := ctx.MatchEndpoint(ctx.Ledger.Devices(), ip, "", time.Minute)
			if len(m.Scopes) != 1 {
				t.Fatal(m.Scopes)
			}
			a := m.Scopes[0].Attachments
			if (len(a) != 0) != tc.want || tc.want && (len(a) != 1 || a[0].Address != addr || len(a[0].Members) != 1) {
				t.Fatalf("attachments: %+v", a)
			}
		})
	}
}

func TestEndpointKeepsOverlappingConnectedVRFsAndAllGatewayAddresses(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("203.0.113.62")
	var devices []*swtele.Device
	for i, spec := range []struct{ vrf, addr string }{
		{"blue", "203.0.113.1/24"}, {"blue", "203.0.113.2/24"}, {"green", "203.0.113.1/25"},
	} {
		mgmt := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		d := routeDevice(mgmt.String())
		d.Collect(swtele.DimAddresses, d.Observed)
		d.Observe(swtele.DimAddresses, evidence.StatusComplete)
		addr := netip.MustParsePrefix(spec.addr)
		port := d.Interfaces.Ensure("Vlan10")
		port.Kind, port.VRF, port.Addresses = swtele.KindSVI, spec.vrf, []swtele.IfAddr{{Prefix: addr}}
		conn := routeEntry(addr.Masked().String(), swtele.NextHop{Action: "connected", Interface: port.Name})
		d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, spec.vrf, "ipv4", conn)}
		devices = append(devices, d)
	}
	ctx := routeContext(devices...)
	m := ctx.MatchEndpoint(devices, ip, "", time.Minute)
	if len(m.Scopes) != 2 || m.Scopes[0].VRF != "green" || len(m.Scopes[0].Attachments) != 1 ||
		m.Scopes[1].VRF != "blue" || len(m.Scopes[1].Attachments) != 2 {
		t.Fatalf("overlapping connected networks: %+v", m.Scopes)
	}
	m = ctx.MatchEndpoint(devices[:1], ip, "blue", time.Minute)
	if len(m.Scopes) != 1 || len(m.Scopes[0].Attachments) != 1 || m.Scopes[0].Attachments[0].Members[0].Mgmt != devices[0].Identity.Mgmt {
		t.Fatal(m.Scopes)
	}
	// An independent management VRF can identify its on-link default gateway
	// even when another VRF has the more specific route.
	d := devices[0]
	port := d.Interfaces.Ensure("mgmt0")
	port.Kind, port.VRF = swtele.KindMgmt, "management"
	port.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix("203.0.113.3/24")}}
	gateway := netip.MustParseAddr("203.0.113.254")
	d.L3.Forwarding = append(d.L3.Forwarding, routeTable(d, port.VRF, "ipv4",
		routeEntry("203.0.113.0/24", swtele.NextHop{Action: "connected", Interface: port.Name}),
		routeEntry("0.0.0.0/0", swtele.NextHop{Action: "via", Address: gateway, Interface: port.Name})))
	ctx = routeContext(devices...)
	m = ctx.MatchEndpoint(devices, ip, "", time.Minute)
	if len(m.Scopes) != 3 {
		t.Fatal(m.Scopes)
	}
	s := m.Scopes[2]
	if s.VRF != "management" || len(s.Attachments) != 0 || len(s.SubnetGateways) != 1 || s.SubnetGateways[0] != gateway {
		t.Fatalf("management port and observed default gateway: %+v", s)
	}
}
