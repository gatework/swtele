package locate_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

func mac(s string) swtele.MAC {
	m, err := swtele.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func sw(name, mgmt, chassis string) *swtele.Device {
	d := swtele.New(device.Device{Name: name, Mgmt: netip.MustParseAddr(mgmt)}, time.Unix(0, 0))
	d.Stack = &swtele.Stack{Kind: swtele.StackIRF, MAC: mac(chassis)}
	return d
}

func TestGatewayUsesARPScope(t *testing.T) {
	t.Parallel()
	d := sw("router", "192.0.2.1", "0200-0000-0001")
	for _, spec := range []struct{ name, vrf, prefix string }{
		{"Vlan10", "blue", "198.51.100.1/24"},
		{"Vlan20", "blue", "198.51.100.65/26"},
		{"Vlan30", "red", "198.51.100.65/26"},
		{"Vlan40", "blue", "198.51.100.129/25"},
		{"Vlan50", "blue", "198.51.100.130/25"},
	} {
		i := d.Interfaces.Ensure(spec.name)
		i.Kind, i.VRF = swtele.KindSVI, spec.vrf
		i.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix(spec.prefix)}}
	}
	for _, tc := range []struct{ ip, vrf, reported, want string }{
		{"198.51.100.79", "blue", "Vlan10", "Vlan10"},
		{"198.51.100.80", "blue", "GE1/0/1", "Vlan20"},
		{"198.51.100.81", "red", "GE1/0/1", "Vlan30"},
		{"198.51.100.149", "blue", "GE1/0/1", "GE1/0/1"},
		{"198.51.100.82", "", "GE1/0/1", "GE1/0/1"},
	} {
		d.L3.ARP = []swtele.ARPEntry{{IP: netip.MustParseAddr(tc.ip), VRF: tc.vrf, Interface: tc.reported, MAC: mac("0200-0000-0099")}}
		l := ledger.New("x", time.Time{}, []*swtele.Device{d})
		got := locate.New(l, topology.Build(l), locate.Options{}).Locate(tc.ip)
		if len(got.Gateways) != 1 || got.Gateways[0].Interface != tc.want || got.Gateways[0].VRF != tc.vrf {
			t.Errorf("%s (%s): %+v, want %s", tc.ip, tc.vrf, got.Gateways, tc.want)
		}
	}
}

func port(d *swtele.Device, name string, up bool) *swtele.Interface {
	i := d.Interfaces.Ensure(name)
	i.Kind = swtele.KindPhysical
	if up {
		i.Oper = swtele.StateUp
	} else {
		i.Oper = swtele.StateDown
	}
	return i
}

// fleet: core (gateway) -- Te1/0/1 ... Te1/0/49 -- access; access has
// a PC on GE1/0/5 and an AP on GE1/0/7 with two wireless clients.
func fleet() *ledger.Ledger {
	core := sw("core", "192.0.2.1", "0000-0000-0c01")
	access := sw("access", "192.0.2.2", "0000-0000-0a01")
	access.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	port(core, "Ten-GigabitEthernet1/0/1", true)
	for n, pfx := range []string{"192.0.2.1/26", "198.51.100.1/24"} {
		svi := core.Interfaces.Ensure("Vlan-interface" + []string{"10", "20"}[n])
		svi.Kind, svi.Oper = swtele.KindSVI, swtele.StateUp
		svi.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix(pfx), Primary: true}}
	}
	port(access, "Ten-GigabitEthernet1/0/49", true)
	port(access, "GigabitEthernet1/0/5", true)
	port(access, "GigabitEthernet1/0/7", true)
	port(access, "GigabitEthernet1/0/9", false)
	core.Neighbors = []swtele.Neighbor{{LocalPort: "Ten-GigabitEthernet1/0/1", System: "access", Port: "Ten-GigabitEthernet1/0/49", ChassisMAC: mac("0000-0000-0a01")}}
	access.Neighbors = []swtele.Neighbor{
		{LocalPort: "Ten-GigabitEthernet1/0/49", System: "core", Port: "Ten-GigabitEthernet1/0/1", ChassisMAC: mac("0000-0000-0c01")},
		{LocalPort: "GigabitEthernet1/0/7", System: "ap-3f", Capabilities: []string{"Bridge", "WLAN Access Point"}},
	}
	pc, w1, w2 := mac("aaaa-0000-0001"), mac("aaaa-0000-0002"), mac("aaaa-0000-0003")
	core.L3.ARP = []swtele.ARPEntry{
		{IP: netip.MustParseAddr("192.0.2.10"), MAC: pc, VLAN: 10, Interface: "Vlan-interface10"},
		{IP: netip.MustParseAddr("192.0.2.11"), MAC: w1, VLAN: 10, Interface: "Vlan-interface10"},
	}
	core.L2.MACs = []swtele.MACEntry{
		{MAC: pc, VLAN: 10, Port: "Ten-GigabitEthernet1/0/1", Kind: swtele.MACDynamic},
		{MAC: w1, VLAN: 10, Port: "Ten-GigabitEthernet1/0/1", Kind: swtele.MACDynamic},
	}
	access.L2.MACs = []swtele.MACEntry{
		{MAC: pc, VLAN: 10, Port: "GE1/0/5", Kind: swtele.MACDynamic},
		{MAC: pc, VLAN: 20, Port: "GigabitEthernet1/0/5", Kind: swtele.MACDynamic},
		{MAC: mac("0000-0000-0009"), Port: "GE1/0/5", Kind: swtele.MACSystem},
		{MAC: mac("0000-0000-0008"), Port: "GE1/0/5", Kind: swtele.MACRemote},
		{Port: "GE1/0/5", Kind: swtele.MACDynamic},
		{MAC: w1, VLAN: 10, Port: "GigabitEthernet1/0/7", Kind: swtele.MACDynamic},
		{MAC: w2, VLAN: 10, Port: "GigabitEthernet1/0/7", Kind: swtele.MACDynamic},
	}
	devices := []*swtele.Device{core, access}
	for _, d := range devices {
		d.Observe(swtele.DimARP, evidence.StatusComplete)
		d.Observe(swtele.DimMAC, evidence.StatusComplete)
		d.Collect(swtele.DimARP, time.Unix(0, 0))
		d.Collect(swtele.DimMAC, time.Unix(0, 0))
		d.Collect(swtele.DimNeighbors, time.Unix(0, 0))
		d.Collect(swtele.DimAddresses, time.Unix(0, 0))
		d.Collect(swtele.DimSTP, time.Unix(0, 0))
	}
	return ledger.New("t", time.Unix(0, 0), devices)
}

func TestLocate(t *testing.T) {
	t.Parallel()
	l := fleet()
	g := topology.Build(l)
	if len(g.Links) != 2 || g.Links[0].State != topology.Confirmed {
		t.Fatalf("links %+v", g.Links)
	}
	x := locate.New(l, g, locate.Options{})

	pc := x.Locate("192.0.2.10")
	if mapped := x.Locate("::ffff:192.0.2.10"); mapped.IP != pc.IP || mapped.Confidence != pc.Confidence || len(mapped.Access) != 1 {
		t.Errorf("mapped IPv4: %+v", mapped)
	}
	if pc.Confidence != locate.Exact || len(pc.Access) != 1 || pc.Access[0].Device != "access" || pc.Access[0].Interface != "GE1/0/5" {
		t.Errorf("pc %+v", pc)
	}
	if len(pc.Gateways) != 1 || pc.Gateways[0].Device != "core" || pc.Gateways[0].Interface != "Vlan-interface10" || len(pc.Path) != 1 || pc.Path[0].Device != "core" {
		t.Errorf("pc gateway/path %+v %+v", pc.Gateways, pc.Path)
	}

	// A wireless client is learned on the port facing the AP, an
	// unmanaged bridge: located behind it.
	w := x.Locate("192.0.2.11")
	if w.Confidence != locate.Shared || w.Access[0].Interface != "GigabitEthernet1/0/7" || w.Access[0].Neighbor != "ap-3f" {
		t.Errorf("wireless %+v", w)
	}
	if peer, ok := w.AccessPeer(); !ok || peer.Kind != locate.PeerAP || peer.Evidence != "advertised_capability" || peer.Owns(w.IP, w.MAC) {
		t.Errorf("AP-facing switch port: peer %+v, found %t", peer, ok)
	}

	// Located by MAC alone, without ARP.
	if m := x.Locate("aaaa.0000.0003"); m.Confidence != locate.Shared || m.IP.IsValid() {
		t.Errorf("by mac %+v", m)
	}
	if u := x.Locate("198.51.100.99"); u.Confidence != locate.Unknown {
		t.Errorf("unknown %+v", u)
	}
	if r := g.Role(l.Device("access"), "GigabitEthernet1/0/9"); r != topology.RoleUnused {
		t.Errorf("down port role %s", r)
	}
	if own := x.Locate("198.51.100.1"); own.Confidence != locate.Device || own.Device != "core" || own.Interface != "Vlan-interface20" {
		t.Errorf("owned interface IP without ARP: %+v", own)
	}
	if own := x.Locate("192.0.2.2"); own.Confidence != locate.Device || own.Device != "access" || own.Interface != "" {
		t.Errorf("management IP without known interface: %+v", own)
	}

	access := l.Device("access")
	access.Observe(swtele.DimNeighbors, evidence.StatusPartial)
	weak := x.Locate("192.0.2.10")
	if weak.Confidence != locate.Candidate || len(weak.Access) != 0 || len(weak.Candidates) != 1 || len(weak.Notes) == 0 {
		t.Errorf("partial neighbors: %+v", weak)
	}
	if got := x.Sightings(); len(got) != 1 || got[0].IP.String() != "192.0.2.11" {
		t.Errorf("sightings with partial neighbors: %+v", got)
	}
	access.L2.MACs = nil
	l = ledger.New("aged", l.At, l.Devices())
	aged := locate.New(l, topology.Build(l), locate.Options{}).Locate("192.0.2.10")
	if aged.Confidence != locate.GatewayOnly || len(aged.Path) != 1 || len(aged.Access)+len(aged.Candidates) != 0 {
		t.Errorf("managed transit after peer aged the entry: %+v", aged)
	}
}

func TestAccessPeerIdentity(t *testing.T) {
	t.Parallel()
	l := fleet()
	access := l.Device("access")
	n := &access.Neighbors[1]
	n.Protocol, n.Port = "lldp", "Ethernet1"
	n.Capabilities = []string{"Bridge", "Router"}
	n.SysDesc = "Comware Platform Software\nH3C WA6320-HI\nCopyright"
	n.MgmtAddr, n.ChassisMAC = netip.MustParseAddr("192.0.2.15"), mac("0200-0000-0300")
	query := func() locate.Location {
		return locate.New(l, topology.Build(l), locate.Options{}).Locate("192.0.2.11")
	}
	got := query()
	peer, ok := got.AccessPeer()
	if !ok || peer.Kind != locate.PeerAP || peer.Model != "H3C WA6320-HI" || peer.Port != "Ethernet1" || peer.Evidence != "advertised_model" {
		t.Fatalf("advertised AP model: %+v, found %t", peer, ok)
	}
	if peer.Owns(got.IP, got.MAC) || !peer.Owns(n.MgmtAddr, got.MAC) || !peer.Owns(netip.Addr{}, n.ChassisMAC) {
		t.Error("peer identity must match the advertised management IP or chassis MAC")
	}
	n.SysDesc = "Upstream of H3C WA6320-HI"
	access.Interfaces.Get(n.LocalPort).Desc = "TO_AP-3F"
	if peer, ok = query().AccessPeer(); !ok || peer.Kind != locate.PeerUnknown {
		t.Fatalf("incidental AP references identified equipment: %+v", peer)
	}
	n.Capabilities = []string{"W"}
	got = query()
	if peer, ok = got.AccessPeer(); !ok || peer.Kind != locate.PeerAP || got.Confidence != locate.Shared {
		t.Fatalf("LLDP WLAN capability: %+v", got)
	}
	access.Neighbors = append(access.Neighbors, swtele.Neighbor{LocalPort: n.LocalPort, System: "other", ChassisID: "other-switch", Port: "Ethernet2", Protocol: "lldp"})
	got = query()
	if _, ok := got.AccessPeer(); ok || len(got.Access) != 1 || len(got.Access[0].Peers) != 2 || got.Access[0].Neighbor != "" {
		t.Fatalf("several neighbors on one port: %+v", got)
	}
}

func TestPartialFDBCannotVerifyEdge(t *testing.T) {
	t.Parallel()
	l := fleet()
	d := l.Device("access")
	d.Coverage = d.Coverage.With(swtele.DimMAC, evidence.StatusPartial)
	p := locate.New(l, topology.Build(l), locate.Options{}).Locate("192.0.2.10")
	if p.Confidence != locate.Candidate || len(p.Access) != 0 || len(p.Candidates) != 1 {
		t.Fatal(p)
	}
}

func TestIPAttachmentNeedsCompleteARP(t *testing.T) {
	t.Parallel()
	for _, status := range []evidence.Status{evidence.StatusPartial, evidence.StatusFailed, evidence.StatusUnsupported, evidence.StatusNotRequested} {
		t.Run(string(status), func(t *testing.T) {
			t.Parallel()
			l := fleet()
			core := l.Device("core")
			core.Coverage = core.Coverage.With(swtele.DimARP, status)
			x := locate.New(l, topology.Build(l), locate.Options{VLAN: 10, MaxSkew: time.Minute})
			got := x.Locate("192.0.2.10")
			if got.Confidence != locate.Candidate || len(got.Bindings) != 1 || len(got.Access) != 0 || len(got.Candidates) != 1 || got.Candidates[0].Reason == "" || len(x.Sightings()) != 0 {
				t.Fatalf("unverified address promoted to endpoint: %+v", got)
			}
			if m := x.Locate("aaaa-0000-0001"); m.Confidence != locate.Exact || len(m.Access) != 1 {
				t.Fatalf("independent MAC lookup: %+v", m)
			}
		})
	}
}
