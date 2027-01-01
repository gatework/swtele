package locate_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"

	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

func TestAddressBindingsStayInTheirRoutingDomain(t *testing.T) {
	base := fleet()
	d := base.Device("core")
	a := d.L3.ARP[0]
	d.L3.ARP[0].VRF = "office"
	a.MAC = mac("0200-0000-0099")
	a.VRF = "lab"
	d.L3.ARP = append(d.L3.ARP, a)
	l := ledger.New("conflict", base.At, base.Devices())
	g := topology.Build(l)
	got := locate.New(l, g, locate.Options{}).Locate(a.IP.String())
	if got.Confidence != locate.Ambiguous || !got.MAC.IsZero() || len(got.Bindings) != 2 {
		t.Fatalf("overlap %+v", got)
	}
	got = locate.New(l, g, locate.Options{VRF: "office", VLAN: 10}).Locate(a.IP.String())
	if got.Confidence != locate.Exact || len(got.Bindings) != 1 || got.Bindings[0].VRF != "office" {
		t.Fatalf("office %+v", got)
	}
	if got := locate.New(l, g, locate.Options{}).Sightings(); len(got) != 1 || got[0].IP == a.IP {
		t.Fatalf("ambiguous history %+v", got)
	}
	// Two MACs in the same VRF are a conflict. Keep both positive ARP
	// observations for inventory queries even if only one was learned locally.
	d.L3.ARP[len(d.L3.ARP)-1].VRF = "office"
	l = ledger.New("ip-conflict", base.At, base.Devices())
	var conflicts int
	for _, s := range locate.New(l, topology.Build(l), locate.Options{}).Observations() {
		if s.IP != a.IP {
			continue
		}
		if s.Level != string(locate.Ambiguous) || s.Port != "" || len(s.Bindings) == 0 {
			t.Fatalf("unsupported unique attachment: %+v", s)
		}
		conflicts++
	}
	if conflicts != 2 {
		t.Fatalf("conflicting address retained %d bindings", conflicts)
	}

}

func TestUnconnectedARPAndFDBRemainCandidates(t *testing.T) {
	l := fleet()
	l.Device("core").Neighbors = nil
	got := locate.New(l, topology.Build(l), locate.Options{}).Locate("192.0.2.10")
	if got.Confidence != locate.Candidate || len(got.Access) != 0 || len(got.Candidates) == 0 {
		t.Fatalf("uncorroborated attachment %+v", got)
	}
}

func TestOverlappingInterfaceAddressIsNotAUniqueNeighbor(t *testing.T) {
	t.Parallel()
	base := fleet()
	core, edge := base.Device("core"), base.Device("access")
	ip := netip.MustParseAddr("198.51.100.1")
	core.Interfaces.Get("Vlan20").VRF = "blue"
	svi := edge.Interfaces.Ensure("Vlan30")
	svi.VRF, svi.Addresses = "red", []swtele.IfAddr{{Prefix: netip.PrefixFrom(ip, 24)}}
	edge.Neighbors[1] = swtele.Neighbor{LocalPort: "GE1/0/7", MgmtAddr: ip, Capabilities: []string{"Bridge"}}
	l := ledger.New("overlap", base.At, base.Devices())
	if l.Device(ip.String()) != nil || l.Remote(swtele.Neighbor{MgmtAddr: ip}) != nil {
		t.Error("a shared service IP identified one switch")
	}
	g := topology.Build(l)
	if got := locate.New(l, g, locate.Options{}).Locate("192.0.2.11"); got.Confidence != locate.Candidate || len(got.Access) != 0 {
		t.Errorf("an unresolved managed neighbor became a terminal: %+v", got)
	}
	if got := locate.New(l, g, locate.Options{}).Locate(ip.String()); got.Confidence != locate.Ambiguous || len(got.Owners) != 2 {
		t.Errorf("missing interface owners: %+v", got)
	}
	if got := locate.New(l, g, locate.Options{VRF: "red"}).Locate(ip.String()); got.Device != edge.Name() || got.Interface != svi.Name {
		t.Errorf("red interface: %+v", got)
	}
	// A neighbor explicitly advertising the inventory management address is
	// still identifiable, even if a tenant interface also uses that address.
	svi.Addresses[0].Prefix = netip.PrefixFrom(core.Identity.Mgmt, 24)
	l = ledger.New("management", base.At, base.Devices())
	if l.Remote(swtele.Neighbor{MgmtAddr: core.Identity.Mgmt}) != core {
		t.Error("lost inventory management address")
	}
}

func TestMACLookupRequiresEvidenceInSelectedVRF(t *testing.T) {
	t.Parallel()
	base := fleet()
	core, edge := base.Device("core"), base.Device("access")
	owner := mac("0200-0000-0099")
	core.Interfaces.Get("Vlan10").MAC, core.Interfaces.Get("Vlan10").VRF = owner, "blue"
	core.Interfaces.Get("Vlan20").MAC, core.Interfaces.Get("Vlan20").VRF = owner, "red"
	client := mac("aaaa-0000-0003") // learned behind the AP in VLAN 10, no ARP
	edge.Interfaces.Ensure("Vlan10").VRF = "blue"
	l := ledger.New("vrfs", base.At, base.Devices())
	g := topology.Build(l)
	query := func(mac swtele.MAC, o locate.Options) locate.Location {
		return locate.New(l, g, o).Locate(mac.String())
	}
	if got := query(owner, locate.Options{VRF: "red"}); got.Confidence != locate.Device || got.Interface != "Vlan-interface20" {
		t.Errorf("scoped device MAC: %+v", got)
	}
	if got := query(owner, locate.Options{VLAN: 99}); got.Confidence != locate.Unknown {
		t.Errorf("MAC outside selected VLAN: %+v", got)
	}
	if got := query(client, locate.Options{VRF: "red"}); got.Confidence != locate.Unknown {
		t.Errorf("FDB from a different VRF: %+v", got)
	}
	if got := query(client, locate.Options{VRF: "blue"}); got.Confidence != locate.Shared {
		t.Errorf("FDB in a locally observed VRF: %+v", got)
	}
}

func TestARPReplyFromRouterDoesNotMakeItTheIPOwner(t *testing.T) {
	t.Parallel()
	base := fleet()
	core := base.Device("core")
	svi := core.Interfaces.Get("Vlan10")
	svi.MAC = core.L3.ARP[0].MAC
	l := ledger.New("proxy-arp", base.At, base.Devices())
	x := locate.New(l, topology.Build(l), locate.Options{})
	got := x.Locate(core.L3.ARP[0].IP.String())
	if got.Confidence != locate.GatewayOnly || len(got.Bindings) != 1 || got.Device != "" || len(got.Access) != 0 {
		t.Fatalf("ARP respondent claimed the terminal IP: %+v", got)
	}
	if actual := x.Locate(svi.MAC.String()); actual.Confidence != locate.Device || actual.Device != core.Name() {
		t.Fatalf("router MAC ownership: %+v", actual)
	}
}

func TestFabricForwardingNeedsAlignedLocalEvidence(t *testing.T) {
	l := fleet()
	leaf, edge := l.Device("core"), l.Device("access")
	edge.Observe(swtele.DimMAC, evidence.StatusComplete)
	x := locate.New(l, topology.Build(l), locate.Options{})
	client := leaf.L3.ARP[0].MAC
	follow := func(at time.Time) locate.Location {
		return x.Downstream(leaf, "Ten-GigabitEthernet1/0/1", client, 10, at, time.Minute)
	}
	if got := follow(l.At); got.Confidence != locate.Exact || got.Access[0].Device != "access" {
		t.Fatalf("aligned local entry: %+v", got)
	}
	if got := follow(l.At.Add(time.Hour)); got.Confidence != locate.Candidate {
		t.Fatalf("stale forwarding: %+v", got)
	}
	leaf.Collect(swtele.DimNeighbors, l.At.Add(-45*time.Second))
	edge.Collect(swtele.DimNeighbors, l.At)
	edge.Collected[swtele.DimMAC] = l.At.Add(45 * time.Second)
	if got := follow(l.At); got.Confidence != locate.Candidate || len(got.Access) != 0 {
		t.Fatalf("each observation fits separately, but not together: %+v", got)
	}
	edge.Observe(swtele.DimMAC, evidence.StatusPartial)
	if got := x.Downstream(edge, "GE1/0/5", client, 10, l.At, time.Minute); got.Confidence != locate.Candidate {
		t.Fatalf("incomplete local table: %+v", got)
	}
}

func TestMACWithMultipleAddressesPreservesBindings(t *testing.T) {
	l := fleet()
	core := l.Device("core")
	a := core.L3.ARP[0]
	a.IP = netip.MustParseAddr("192.0.2.66")
	core.L3.ARP = append(core.L3.ARP, a)
	l = ledger.New("aliases", l.At, l.Devices())
	got := locate.New(l, topology.Build(l), locate.Options{}).Locate(a.MAC.String())
	if got.Confidence != locate.Exact || len(got.Bindings) != 2 || got.IP.IsValid() {
		t.Fatalf("MAC address aliases: %+v", got)
	}
}

func TestWiredAttachmentUsesOriginalObservationTimes(t *testing.T) {
	t.Parallel()
	l := fleet()
	core, edge := l.Device("core"), l.Device("access")
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	stale := at.Add(-time.Hour)
	for _, tc := range []struct {
		name                         string
		arp, fdb, edgeLLDP, coreLLDP time.Time
		confirmed                    bool
	}{
		{"aligned", at, at.Add(time.Minute), at, at, true},
		{"inherited ARP", stale, at, at, at, false},
		{"inherited FDB", at, stale, at, at, false},
		{"unknown binding time", time.Time{}, at, at, at, false},
		{"unknown FDB time", at, time.Time{}, at, at, false},
		{"old role evidence", at, at, stale, at, false},
		{"old reciprocal link", at, at, at, stale, false},
	} {
		core.Collected = map[evidence.Dimension]time.Time{swtele.DimARP: tc.arp, swtele.DimMAC: at, swtele.DimNeighbors: tc.coreLLDP}
		edge.Collected = map[evidence.Dimension]time.Time{swtele.DimMAC: tc.fdb, swtele.DimNeighbors: tc.edgeLLDP}
		x := locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute})
		got := x.Locate("192.0.2.10")
		_, ok := got.Attachment()
		if ok != tc.confirmed || len(got.Bindings) != 1 || !got.Bindings[0].ObservedAt.Equal(tc.arp) {
			t.Fatalf("%s attachment %+v", tc.name, got)
		}
		if tc.confirmed {
			if len(x.Sightings()) != 2 || !got.Access[0].ObservedAt.Equal(tc.fdb) || !got.Access[0].RoleObservedAt.Equal(tc.edgeLLDP) {
				t.Fatalf("%s missing source times %+v", tc.name, got)
			}
		} else if got.Confidence != locate.Candidate || len(got.Candidates) == 0 || len(x.Sightings()) != 0 {
			t.Fatalf("%s recorded an unsupported sighting %+v", tc.name, got)
		}
	}
}

func TestHistoryRequiresComparableWirelessObservations(t *testing.T) {
	var history locate.Record
	sighting := locate.Sighting{IP: netip.MustParseAddr("192.0.2.1"), MAC: mac("0200.0000.0001"), Level: "wireless_ap", ObservedAt: time.Unix(1, 0)}
	for _, sample := range []struct {
		source, ap string
		vni        int
		moved      bool
	}{
		{"first", "A", 10, false}, {"second", "B", 10, false}, {"second", "C", 20, false}, {"second", "D", 20, true},
	} {
		sighting.ObservedAt = sighting.ObservedAt.Add(time.Minute)
		sighting.Associations = []locate.Association{{Source: sample.source, Device: netip.MustParseAddr("192.0.2.2"), AP: sample.ap, VNI: sample.vni}}
		if moved := history.Observe(sighting, "batch"); moved != sample.moved {
			t.Fatalf("%+v: moved=%v", sample, moved)
		}
	}
}

func TestDownstreamRetainsEachAggregateBranch(t *testing.T) {
	t.Parallel()
	base := fleet()
	core, edge := base.Device("core"), base.Device("access")
	peer := sw("access-two", "192.0.2.3", "0000-0000-0a02")
	peer.Neighbors = []swtele.Neighbor{{System: core.Name(), LocalPort: "Eth1/1", Port: "Eth1/2"}}
	core.Neighbors = append(core.Neighbors, swtele.Neighbor{System: peer.Name(), LocalPort: "Eth1/2", Port: "Eth1/1"})
	core.Aggregates = []swtele.Aggregate{{Name: "Po1", Members: []swtele.AggMember{{Port: core.Neighbors[0].LocalPort}, {Port: "Ethernet1/2"}}}}
	client := core.L3.ARP[0].MAC
	port(peer, "Ethernet1/3", true)
	peer.L2.MACs = []swtele.MACEntry{{MAC: client, VLAN: 10, Port: "Eth1/3"}}
	for _, dim := range []evidence.Dimension{swtele.DimMAC, swtele.DimNeighbors, swtele.DimSTP} {
		peer.Collect(dim, base.At)
	}
	for _, d := range []*swtele.Device{edge, peer} {
		d.Observe(swtele.DimMAC, evidence.StatusComplete)
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	}
	l := ledger.New("", base.At, []*swtele.Device{core, edge, peer})
	x := locate.New(l, topology.Build(l), locate.Options{})
	follow := func() locate.Location { return x.Downstream(core, "Port-channel1", client, 10, l.At, time.Minute) }
	if got := follow(); got.Confidence != locate.Ambiguous || len(got.Access) != 2 {
		t.Fatalf("two observed branches: %+v", got)
	}
	peer.Collected[swtele.DimMAC] = l.At.Add(time.Hour)
	peer.Collect(swtele.DimNeighbors, l.At)
	if got := follow(); got.Confidence != locate.Candidate || len(got.Candidates) != 2 {
		t.Fatalf("stale branch competes with current branch: %+v", got)
	}
}

func TestMACOnOnePortInMultipleVLANs(t *testing.T) {
	t.Parallel()
	base := fleet()
	edge := base.Device("access")
	client := mac("0200-0000-0088")
	for _, vlan := range []int{10, 20, 20} {
		edge.L2.MACs = append(edge.L2.MACs, swtele.MACEntry{MAC: client, VLAN: vlan, Port: "GE1/0/7", Kind: swtele.MACDynamic})
	}
	l := ledger.New("multi", base.At, base.Devices())
	g := topology.Build(l)
	locateClient := func(vlan int) locate.Location {
		return locate.New(l, g, locate.Options{VLAN: vlan}).Locate(client.String())
	}
	if got := locateClient(0); got.Confidence != locate.Ambiguous || len(got.Access) != 2 {
		t.Fatalf("cross-VLAN evidence collapsed: %+v", got)
	}
	if got := locateClient(20); len(got.Access) != 1 || got.Access[0].VLAN != 20 {
		t.Fatalf("selected VLAN lost: %+v", got)
	}
}

func TestWirelessControllerChangeBreaksContinuity(t *testing.T) {
	t.Parallel()
	s := locate.Sighting{IP: netip.MustParseAddr("192.0.2.10"), MAC: mac("0200.0000.0001"), Level: "wireless_ap", ObservedAt: time.Unix(1700000000, 0), Ports: []locate.Port{{Mgmt: "192.0.2.1", Interface: "Eth1/1"}}}
	var h locate.Record
	for i, tc := range []struct {
		ac, ap      string
		carry, move bool
	}{
		{"192.0.2.2", "west", false, false},
		{"192.0.2.3", "west", false, false},
		{"192.0.2.3", "west", true, false},
		{"192.0.2.2", "east", false, false},
		{"192.0.2.2", "north", false, true},
	} {
		s.ObservedAt = s.ObservedAt.Add(time.Minute)
		s.Associations = []locate.Association{{Source: "campus", Device: netip.MustParseAddr(tc.ac), AP: tc.ap}}
		before := h.Place.Since
		moved := h.Observe(s, "batch")
		if moved != tc.move || h.Place.Since.Equal(before) != tc.carry || !tc.carry && !h.Place.Since.Equal(s.ObservedAt) {
			t.Errorf("sample %d, move=%t since=%v at=%v", i, moved, h.Place.Since, s.ObservedAt)
		}
	}
}

func TestMissingWirelessControllerCannotEstablishIdentity(t *testing.T) {
	t.Parallel()
	s := locate.Sighting{IP: netip.MustParseAddr("192.0.2.10"), MAC: mac("0200.0000.0001"), Level: "wireless_ap", ObservedAt: time.Unix(1700000000, 0)}
	var h locate.Record
	for _, ap := range []string{"west", "west", "north"} {
		s.ObservedAt = s.ObservedAt.Add(time.Minute)
		s.Associations = []locate.Association{{Source: "campus", AP: ap}}
		if moved := h.Observe(s, "sample"); moved || !h.Place.Since.Equal(s.ObservedAt) {
			t.Errorf("unidentified controller: moved=%v since=%v observed=%v", moved, h.Place.Since, s.ObservedAt)
		}
	}
}

func TestConflictingMACsRequireOneScopeAndNoOwner(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("192.0.2.99")
	first := locate.Binding{IP: ip, MAC: mac("0200-0000-0001"), Site: "east", VLAN: 10}
	second := first
	second.MAC, second.VRF = mac("0200-0000-0002"), "default"
	l := locate.Location{IP: ip, Confidence: locate.Ambiguous, Bindings: []locate.Binding{second, first, first}}
	if got := l.ConflictingMACs(); len(got) != 2 || got[0] != first.MAC.String() || got[1] != second.MAC.String() {
		t.Fatal(got)
	}
	l.Owners = []locate.AddressOwner{{Mgmt: "192.0.2.1"}}
	if got := l.ConflictingMACs(); len(got) > 0 {
		t.Fatal(got)
	}
	l.Owners = nil
	for _, change := range []func(*locate.Binding){
		func(b *locate.Binding) { b.Site = "west" },
		func(b *locate.Binding) { b.VRF = "blue" },
		func(b *locate.Binding) { b.VLAN = 11 },
		func(b *locate.Binding) { b.IP = netip.MustParseAddr("192.0.2.98") },
		func(b *locate.Binding) { b.MAC = first.MAC },
		func(b *locate.Binding) { b.MAC = swtele.MAC{} },
		func(b *locate.Binding) { b.MAC = swtele.MAC{1, 0, 0, 0, 0, 2} },
	} {
		l.Bindings[0] = second
		change(&l.Bindings[0])
		if got := l.ConflictingMACs(); len(got) > 0 {
			t.Fatalf("unexpected lookup for %+v: %v", l.Bindings, got)
		}
	}
}
