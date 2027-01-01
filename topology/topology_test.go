package topology_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

func mac(s string) swtele.MAC {
	m, _ := swtele.ParseMAC(s)
	return m
}

// A neighbor advertised twice on one port, once by port name and once by
// port MAC, is one confirmed cable.
func TestDuplicateAdvertisements(t *testing.T) {
	t.Parallel()
	leaf := swtele.New(device.Device{Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(0, 0))
	mg := swtele.New(device.Device{Name: "mg", Mgmt: netip.MustParseAddr("192.0.2.2")}, time.Unix(0, 0))
	mg.Stack = &swtele.Stack{Kind: swtele.StackIRF, MAC: mac("0000-0000-0002")}
	ge := mg.Interfaces.Ensure("GigabitEthernet1/0/1")
	ge.Kind, ge.MAC = swtele.KindPhysical, mac("0000-0000-0a01")
	leaf.Neighbors = []swtele.Neighbor{
		{LocalPort: "mgmt0", System: "mg", Port: "GigabitEthernet1/0/1", Protocol: "lldp"},
		{LocalPort: "mgmt0", System: "mg", Port: "0000.0000.0a01", Protocol: "cdp"},
	}
	mg.Neighbors = []swtele.Neighbor{{LocalPort: "GigabitEthernet1/0/1", System: "leaf", Port: "mgmt0", Protocol: "lldp"}}
	g := topology.Build(ledger.New("t", time.Unix(0, 0), []*swtele.Device{leaf, mg}))
	if len(g.Links) != 1 || g.Links[0].State != topology.Confirmed ||
		len(g.Links[0].Neighbor.ObservedProtocols()) != 2 || len(g.Links[0].Reversed().Neighbor.ObservedProtocols()) != 1 {
		t.Fatalf("links %+v", g.Links)
	}

	// The reverse advertisement can identify leaf by an interface MAC
	// and its port by a different CLI spelling.
	mgmt := leaf.Interfaces.Ensure("mgmt0")
	mgmt.Kind, mgmt.MAC = swtele.KindMgmt, mac("0000-0000-0a00")
	mg.Neighbors[0].System, mg.Neighbors[0].ChassisMAC, mg.Neighbors[0].Port = "", mgmt.MAC, mgmt.MAC.String()
	l := ledger.New("t", time.Unix(0, 0), []*swtele.Device{leaf, mg})
	if g := topology.Build(l); len(g.Links) != 1 || g.Links[0].State != topology.Confirmed {
		t.Fatalf("interface MAC reverse advertisement: %+v", g.Links)
	}

	mg.Neighbors[0].Port = "mgmt1"
	g = topology.Build(l)
	if len(g.Links) != 2 || g.Links[0].State != topology.OneWay || g.Links[1].State != topology.OneWay {
		t.Errorf("different return port: %+v", g.Links)
	}

	mg.Neighbors[0].Port = "mgmt0"
	mg.Neighbors = append(mg.Neighbors, swtele.Neighbor{Protocol: "lldp", LocalPort: ge.Name, System: "other"},
		swtele.Neighbor{Protocol: "cdp", LocalPort: ge.Name, System: "leaf", Port: "mgmt0"})
	g = topology.Build(l)
	for _, link := range g.Links {
		if link.B.Device != nil && link.State != topology.Shared {
			t.Errorf("shared segment claimed as %s", link.State)
		}
	}
}

func TestHostAdapter(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(0, 0))
	i := d.Interfaces.Ensure("Ethernet1/1")
	i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
	d.Neighbors = []swtele.Neighbor{{LocalPort: "Ethernet1/1", Platform: "Broadcom P210p NetXtreme-E Dual-port 10Gb Ethernet PCIe Adapter", Capabilities: []string{"Bridge"}}}
	d.Neighbors = append(d.Neighbors, swtele.Neighbor{LocalPort: "Ethernet1/2", Protocol: "lldp", System: "host", Platform: "x", Capabilities: []string{"S"}})
	i = d.Interfaces.Ensure("Ethernet1/2")
	i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
	g := topology.Build(ledger.New("t", time.Unix(0, 0), []*swtele.Device{d}))
	if r := g.Role(d, "Ethernet1/2"); r != topology.RoleEdge {
		t.Errorf("station port role %s, want edge", r)
	}
	if r := g.Role(d, "Ethernet1/1"); r != topology.RoleEdge {
		t.Errorf("server NIC port role %s, want edge", r)
	}
}

func TestPeerIndexUsesCurrentLinkAndAggregateMembers(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Name: "switch", Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Time{})
	r := swtele.New(device.Device{Name: "router", Mgmt: netip.MustParseAddr("192.0.2.2")}, time.Time{})
	d.Neighbors = []swtele.Neighbor{
		{LocalPort: "Ethernet1/1", Protocol: "lldp", System: "outside", Port: "eth0"},
		{LocalPort: "Ethernet1/2", Protocol: "lldp", System: "router", Port: "Ethernet1/3"},
	}
	d.Aggregates = []swtele.Aggregate{
		{Name: "port-channel9", Members: []swtele.AggMember{{Port: "Eth1/1"}, {Port: "Eth1/2"}}},
		{Name: "port-channel10", Members: []swtele.AggMember{{Port: "Eth1/1"}}},
	}
	g := topology.Build(ledger.New("x", time.Time{}, []*swtele.Device{d, r}))
	g.MarkUnobserved(func(n swtele.Neighbor) bool { return n.System == "outside" })
	for _, tc := range []struct {
		d, want *swtele.Device
		port    string
		outside bool
	}{
		{d, r, "Po9", false}, {d, r, "Eth1/2", false}, {r, d, "Eth1/3", false},
		{d, nil, "Eth1/1", true}, {d, nil, "Po10", true},
	} {
		got, ok := g.Peer(tc.d, tc.port)
		if !ok || got.Device != tc.want || got.Unobserved != tc.outside {
			t.Errorf("%s: peer %+v, found=%v", tc.port, got, ok)
		}
	}
	if _, ok := g.Peer(d, "Ethernet1/4"); ok {
		t.Error("port without a link has a peer")
	}
}

func TestDiscover(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Name: "core", Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(0, 0))
	for _, p := range []string{"XGE1/0/1", "XGE1/0/2", "GE1/0/3"} {
		i := d.Interfaces.Ensure(p)
		i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
	}
	d.Neighbors = []swtele.Neighbor{
		{LocalPort: "XGE1/0/1", Protocol: "lldp", System: "edge-9", Capabilities: []string{"Bridge", "Router"}, MgmtAddr: netip.MustParseAddr("192.0.2.9"),
			SysDesc: "H3C Comware Platform Software"},
		{LocalPort: "XGE1/0/2", Protocol: "lldp", System: "EDGE-9", Capabilities: []string{"Bridge"}},
		{LocalPort: "GE1/0/3", Protocol: "lldp", System: "pc", Capabilities: []string{"S"}},
		{LocalPort: "GE1/0/3", Protocol: "lldp", System: "SIP-T31P", Capabilities: []string{"Bridge", "Telephone"}},
	}
	l := ledger.New("t", time.Unix(0, 0), []*swtele.Device{d})
	got := topology.Build(l).Discover(l)
	if len(got) != 1 || got[0].Name != "edge-9" || got[0].Platform != "h3c" || len(got[0].SeenBy) != 2 || got[0].Mgmt.String() != "192.0.2.9" {
		t.Errorf("discover %+v", got)
	}

	other := swtele.New(device.Device{Name: "other", Mgmt: netip.MustParseAddr("192.0.2.2")}, d.Observed)
	second := d.Neighbors[0]
	second.MgmtAddr = netip.MustParseAddr("192.0.2.10")
	other.Neighbors = []swtele.Neighbor{second}
	l = ledger.New("two", d.Observed, []*swtele.Device{other, d})
	// Restrict only the evidence displayed, never the address-ownership check.
	scoped := topology.Build(l).DiscoverFrom(l, []*swtele.Device{d})
	if len(scoped) != 2 {
		t.Fatalf("ambiguous short name attributed to an address: %+v", scoped)
	}
	for _, c := range scoped {
		if len(c.SeenBy) != 1 || c.SeenBy[0].Device != d || c.Mgmt == second.MgmtAddr ||
			c.Mgmt.IsValid() != (c.SeenBy[0].Port == "XGE1/0/1") {
			t.Fatalf("observer or address mismatch: %+v", c)
		}
	}
	// Both addressed candidates and the unassigned observation remain visible together.
	all := topology.Build(l).Discover(l)
	if len(all) != 3 {
		t.Fatalf("distinct discovery candidates: %+v", all)
	}
	addresses := map[netip.Addr]bool{}
	for _, candidate := range all {
		if len(candidate.SeenBy) != 1 || addresses[candidate.Mgmt] {
			t.Fatalf("ambiguous observations merged: %+v", all)
		}
		addresses[candidate.Mgmt] = true
	}

	d.Neighbors[0].System = "edge-9.example"
	d.Neighbors[1].System = "edge-9.other"
	d.Neighbors = append(d.Neighbors, d.Neighbors[0])
	l = ledger.New("fqdn", d.Observed, []*swtele.Device{d})
	scoped = topology.Build(l).Discover(l)
	if len(scoped) != 2 || len(scoped[0].SeenBy) != 1 || len(scoped[1].SeenBy) != 1 {
		t.Fatalf("distinct domains or duplicate advertisements: %+v", scoped)
	}
}

func TestAggregateKeepsUnobservedPeer(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(1, 0))
	d.Aggregates = []swtele.Aggregate{{Name: "Port-channel1", Members: []swtele.AggMember{{Port: "Ethernet1/1"}, {Port: "Ethernet1/2"}}}}
	d.Neighbors = []swtele.Neighbor{{System: "missing", LocalPort: "Eth1/1"}, {System: "unmanaged", LocalPort: "Eth1/1"}, {System: "another-ap", LocalPort: "Eth1/2"}}
	for range 2 {
		g := topology.Build(ledger.New("", d.Observed, []*swtele.Device{d}))
		g.MarkUnobserved(func(n swtele.Neighbor) bool { return n.System == "missing" })
		for _, port := range []string{"Ethernet1/1", "Po1"} {
			if peer, ok := g.Peer(d, port); !ok || !peer.Unobserved || peer.Name != "missing" {
				t.Fatalf("%s: %+v", port, peer)
			}
		}
		d.Neighbors[0], d.Neighbors[2] = d.Neighbors[2], d.Neighbors[0]
	}
}

func TestSameManagedNeighborOnCompetingPorts(t *testing.T) {
	t.Parallel()
	at := time.Unix(1, 0)
	a := swtele.New(device.Device{Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	b := swtele.New(device.Device{Name: "core", Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	for _, port := range []string{"Eth1/1", "Eth1/2"} {
		a.Neighbors = append(a.Neighbors, swtele.Neighbor{Protocol: "lldp", System: "core", LocalPort: "Eth1/7", Port: port})
		b.Neighbors = append(b.Neighbors, swtele.Neighbor{Protocol: "lldp", System: "edge", LocalPort: port, Port: "Eth1/7"})
	}
	for range 2 {
		g := topology.Build(ledger.New("", at, []*swtele.Device{a, b}))
		if len(g.Links) != 2 || g.Links[0].State != topology.Shared || g.Links[1].State != topology.Shared || g.Connected(a, b) {
			t.Fatalf("conflicting physical links: %+v", g.Links)
		}
		if p, ok := g.Peer(a, "Eth1/7"); !ok || !p.Ambiguous || p.Device != nil {
			t.Fatalf("arbitrary peer %+v", p)
		}
		a.Neighbors[0], a.Neighbors[1] = a.Neighbors[1], a.Neighbors[0]
	}
}

func TestWindowIncludesEverySample(t *testing.T) {
	t.Parallel()
	at := time.Unix(1, 0)
	base, ok := (topology.Window{}).Add(at, time.Minute)
	if !ok {
		t.Fatal("initial sample rejected")
	}
	earlier, ok := base.Add(at.Add(-time.Minute), time.Minute)
	if !ok {
		t.Fatal("boundary rejected")
	}
	if _, ok := earlier.Add(at.Add(time.Second), time.Minute); ok {
		t.Fatal("pairwise overlap incorrectly established one interval")
	}
	if _, ok := base.Add(at.Add(time.Minute), time.Minute); !ok {
		t.Fatal("a competing branch changed the window")
	}
	if _, ok := base.Add(time.Time{}, 0); ok {
		t.Fatal("missing sample was admitted")
	}
}

func TestRoleRequiresUnambiguousObservedAccessIntent(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(1, 0))
	d.Config = &swtele.DeviceConfig{At: d.Observed, TimeBasis: "observed", Source: "snapshot", Ports: map[string]*swtele.PortConfig{
		"GigabitEthernet1/0/1": {Mode: swtele.ModeAccess},
		"GigabitEthernet1/0/2": {Mode: swtele.ModeAccess},
		"GE1/0/2":              {Mode: swtele.ModeTrunk},
		"GigabitEthernet1/0/3": {Edge: swtele.Some(true)},
	}}
	d.Collect(swtele.DimConfig, d.Observed)
	d.Observe(swtele.DimConfig, evidence.StatusComplete)
	i := d.Interfaces.Ensure("GE1/0/3")
	i.Oper = swtele.StateDown
	graph := func() *topology.Graph {
		return topology.Build(ledger.New("test", d.Observed, []*swtele.Device{d}))
	}
	g := graph()
	if g.Role(d, "GE1/0/1") != topology.RoleEdge || g.Role(d, "GE1/0/2") != topology.RoleUnknown || g.Role(d, "GE1/0/3") != topology.RoleUnused {
		t.Fatal("unexpected role for observed, ambiguous or down port")
	}
	d.Config.TimeBasis = "file_mtime"
	if graph().Role(d, "GE1/0/1") != topology.RoleUnknown {
		t.Fatal("file time alone established an access port")
	}
	d.Config.TimeBasis = "observed"
	d.Observe(swtele.DimConfig, evidence.StatusPartial)
	if graph().Role(d, "GE1/0/1") != topology.RoleUnknown {
		t.Fatal("partial configuration established an access port")
	}
}

func TestSilentTrunkIsNotAccessEvidence(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(10, 0))
	d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	d.Observe(swtele.DimSTP, evidence.StatusComplete)
	for n, mode := range map[string]swtele.PortMode{
		"Ethernet1/1": swtele.ModeTrunk, "Ethernet1/2": swtele.ModeRouted,
		"Ethernet1/3": swtele.ModeHybrid, "Ethernet1/4": swtele.ModeAccess,
		"Ethernet1/5": swtele.ModeTrunk, "port-channel6": swtele.ModeTrunk,
		"Ethernet1/7": swtele.ModeTrunk, "Ethernet1/8": swtele.ModeTrunk,
	} {
		i := d.Interfaces.Ensure(n)
		i.Oper, i.Kind = swtele.StateUp, swtele.KindPhysical
		i.Switching = &swtele.Switchport{Mode: mode}
	}
	d.Interfaces.Get("Po6").Kind = swtele.KindAggregate
	member := d.Interfaces.Ensure("Ethernet1/6")
	member.Kind, member.Oper, member.Aggregate = swtele.KindPhysical, swtele.StateUp, "Po6"
	d.Interfaces.Get("Eth1/7").Oper = swtele.StateDown
	d.L2.STP.Ports = []swtele.STPPort{{Port: "Eth1/5", Edge: swtele.Some(true)}}
	d.Neighbors = []swtele.Neighbor{{LocalPort: "Eth1/8", Protocol: "lldp", Platform: "host", Capabilities: []string{"S"}}}
	g := topology.Build(ledger.New("test", d.Observed, []*swtele.Device{d}))
	for port, want := range map[string]topology.Role{
		"Eth1/1": topology.RoleUnknown, "Eth1/2": topology.RoleUnknown, "Eth1/3": topology.RoleUnknown,
		"Eth1/4": topology.RoleEdge, "Eth1/5": topology.RoleEdge, "Eth1/6": topology.RoleUnknown,
		"Po6": topology.RoleUnknown, "Eth1/7": topology.RoleUnused, "Eth1/8": topology.RoleEdge,
	} {
		if got := g.Role(d, port); got != want {
			t.Errorf("%s: got %s, want %s", port, got, want)
		}
	}
}
