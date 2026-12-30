package path_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

func TestForwardingAcrossVRFs(t *testing.T) {
	t.Parallel()
	for _, tc := range []forwardingCase{
		{"ipv4", "198.51.100.9", "203.0.113.9", "203.0.113.0/24", "0.0.0.0/0", "192.0.2.64/30", "192.0.2.65/30", "192.0.2.66/30", "192.0.2.69/30"},
		{"ipv6", "2001:db8:10::9", "2001:db8:20::9", "2001:db8:20::/64", "::/0", "2001:db8:30::/64", "2001:db8:30::1/64", "2001:db8:30::2/64", "2001:db8:30::3/64"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			t.Parallel()
			tc.verify(t)
		})
	}
}

type forwardingCase struct {
	family, source, destination, targetPrefix, defaultRoute string
	transit, egress, peer, other                            string
}

func (tc forwardingCase) verify(t *testing.T) {
	t.Helper()
	l := fleet()
	a, b := l.Device("a1"), l.Device("a2")
	at := a.Observed
	depart, arrive := netip.MustParseAddr(tc.source), netip.MustParseAddr(tc.destination)
	table := func(vrf string, entries ...swtele.ForwardingEntry) swtele.ForwardingTable {
		return swtele.ForwardingTable{VRF: vrf, Family: tc.family, Coverage: evidence.StatusComplete, ObservedAt: at, Entries: entries}
	}
	entry := func(prefix string, hops ...swtele.NextHop) swtele.ForwardingEntry {
		return swtele.ForwardingEntry{Prefix: netip.MustParsePrefix(prefix), Installed: swtele.Some(true), NextHops: hops}
	}
	terminal := func(d *swtele.Device, ip netip.Addr, svi, vrf string, vlan int) locate.Location {
		gw := locate.Gateway{Device: d.Name(), Mgmt: d.Identity.Mgmt.String(), Interface: svi, VRF: vrf, VLAN: vlan}
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimSTP} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		name := "GE1/0/1"
		if vlan == 20 {
			name = "GE1/0/2"
		}
		port := locate.Port{Device: d.Name(), Mgmt: gw.Mgmt, Interface: name, VLAN: vlan, ObservedAt: at, RoleObservedAt: at}
		return locate.Location{Query: ip.String(), IP: ip, Confidence: locate.Exact, Access: []locate.Port{port}, Gateways: []locate.Gateway{gw}}
	}
	addr := func(d *swtele.Device, port, vrf, prefix string) {
		i := d.Interfaces.Ensure(port)
		i.VRF, i.Addresses = vrf, []swtele.IfAddr{{Prefix: netip.MustParsePrefix(prefix)}}
	}
	addr(a, "Ethernet9", "backbone", tc.egress)
	addr(b, "Ethernet9", "tenant", tc.peer)
	link(a, "Ethernet9", b, "Ethernet9", "0000-0000-0a01", "0000-0000-0a02")
	src, dst := terminal(a, depart, "Vlan10", "blue", 10), terminal(b, arrive, "Vlan20", "tenant", 20)
	connected := swtele.NextHop{Action: "connected", Interface: "Ethernet9"}
	next := netip.MustParsePrefix(tc.peer).Addr()
	recursive := swtele.NextHop{Action: "recursive", Address: next}
	drop := swtele.NextHop{Action: "discard"}
	leak := swtele.NextHop{Action: "lookup", VRF: "backbone"}
	a.L3.Forwarding = []swtele.ForwardingTable{
		table("blue", entry(tc.defaultRoute, drop), entry(tc.targetPrefix, leak)),
		table("backbone", entry(tc.targetPrefix, recursive), entry(tc.transit, connected)),
	}
	b.L3.Forwarding = []swtele.ForwardingTable{table("tenant", entry(tc.targetPrefix, swtele.NextHop{Action: "connected", Interface: "Vlan20"}))}
	tr := path.New(l, topology.Build(l), locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute}))
	trace := func() path.Result { return tr.TraceLocations(src, dst) }
	r := trace()
	if r.Status != path.Found || len(r.Routes) != 1 || !r.Routes[0].Delivered || len(r.Routes[0].Steps) != 4 || r.Routes[0].Steps[3].VRF != "tenant" || r.Routes[0].Steps[2].Lookup != next {
		t.Fatalf("VRF leak and recursive route: %+v", r)
	}

	if tc.family == "ipv4" {
		// The same transit network belongs to several isolated links.
		addr(a, "Ethernet10", "backbone", tc.egress)
		addr(b, "Ethernet9", "backbone", tc.peer)
		dst.Gateways[0].VRF = "backbone"
		b.L3.Forwarding[0].VRF = "backbone"
		a.L3.Forwarding[1].Entries[1].NextHops = []swtele.NextHop{{Action: "connected", Interface: "Ethernet10"}}
		if r = trace(); r.Status != path.Partial || len(r.Routes) != 1 || r.Routes[0].Delivered || !strings.Contains(r.Routes[0].Stop.Reason, "邻接") {
			t.Fatalf("subnet alone established forwarding: %+v", r.Routes)
		}
		addr(b, "Ethernet9", "tenant", tc.peer)
		dst.Gateways[0].VRF = "tenant"
		b.L3.Forwarding[0].VRF = "tenant"
		a.L3.Forwarding[1].Entries[1].NextHops = []swtele.NextHop{connected}
	}
	if tc.family == "ipv6" {
		saved := b.L3.Forwarding
		b.L3.Forwarding = nil
		if r = trace(); r.ResultStatus() != "partial" || len(r.Routes) != 1 || !strings.Contains(r.Routes[0].Stop.Reason, "ipv6 运行转发表") {
			t.Fatalf("missing IPv6 table: %+v", r)
		}
		b.L3.Forwarding = saved
		addr(a, "Ethernet10", "backbone", tc.egress)
		connectedWithoutPeer := swtele.NextHop{Action: "connected", Interface: "Ethernet10"}
		a.L3.Forwarding[1].Entries[1].NextHops = []swtele.NextHop{connectedWithoutPeer}
		if r = trace(); r.ResultStatus() != "partial" || len(r.Routes) != 1 || !strings.Contains(r.Routes[0].Stop.Reason, "邻接") {
			t.Fatalf("unobserved IPv6 next-hop link: %+v", r)
		}
		a.L3.Forwarding[1].Entries[1].NextHops = []swtele.NextHop{connected}
	}
	// An identically addressed interface elsewhere cannot replace the
	// routed interface physically present at the far end of Ethernet9.
	other := l.Device("a3")
	addr(b, "Ethernet9", "tenant", tc.other)
	addr(other, "Ethernet8", "backbone", tc.peer)
	other.L3.Forwarding = []swtele.ForwardingTable{table("backbone", entry(tc.defaultRoute, drop))}
	if r = trace(); len(r.Routes) != 1 || r.Routes[0].Stop.Device != a.Name() || !strings.Contains(r.Routes[0].Stop.Reason, next.String()) {
		t.Fatalf("followed a conflicting subnet through another device: %+v", r.Routes)
	}
	addr(b, "Ethernet9", "tenant", tc.peer)
	svi := b.Interfaces.Ensure("Vlan20")
	svi.Admin = swtele.StateDown
	if r = trace(); r.Status != path.Partial || r.Routes[0].Delivered || !strings.Contains(r.Routes[0].Stop.Reason, "停用") {
		t.Fatalf("down egress: %+v", r)
	}
	svi.Admin = swtele.StateUp
	a.L3.Forwarding[1].Entries[0].NextHops = append(a.L3.Forwarding[1].Entries[0].NextHops, drop)
	if r = trace(); r.Status != path.Partial || len(r.Routes) != 2 || !r.Routes[0].Delivered || !strings.Contains(r.Routes[1].Stop.Reason, "丢弃") {
		t.Fatalf("ECMP: %+v", r)
	}
	a.L3.Forwarding[1].Entries[0].NextHops = []swtele.NextHop{recursive}
	a.L3.Forwarding[1].Entries[1].NextHops = []swtele.NextHop{recursive}
	if r = trace(); len(r.Routes) != 1 || !strings.Contains(r.Routes[0].Stop.Reason, "环路") {
		t.Fatalf("loop: %+v", r)
	}
	a.L3.Forwarding[1].Entries[1].NextHops = []swtele.NextHop{connected}
	b.L3.Forwarding[0].ObservedAt = at.Add(time.Hour)
	if r = trace(); len(r.Routes) != 1 || !strings.Contains(r.Routes[0].Stop.Reason, "窗口") {
		t.Fatalf("stale: %+v", r)
	}
	b.L3.Forwarding[0].ObservedAt = at
	b.L3.Forwarding[0].Entries[0].Installed = swtele.Opt[bool]{}
	b.L3.Forwarding[0].Entries[0].Selected = swtele.Some(true)
	if r = trace(); r.Status != path.Partial || r.Routes[0].Steps[3].Source != "rib" {
		t.Fatalf("RIB-only: %+v", r)
	}
	b.L3.Forwarding[0].Entries[0].Selected = swtele.Opt[bool]{}
	b.L3.Forwarding[0].Entries[0].Candidate = true
	if r = trace(); r.Status == path.Found || r.Routes[0].Delivered || !strings.Contains(r.Routes[0].Stop.Reason, "候选路由") {
		t.Fatalf("candidate presented as observed forwarding: %+v", r)
	}
	b.L3.Forwarding[0].Coverage = evidence.StatusPartial
	if r = trace(); r.Routes[0].Delivered || !strings.Contains(r.Routes[0].Stop.Reason, "覆盖不完整") {
		t.Fatalf("partial coverage: %+v", r)
	}
}

func TestIPv6EndpointBindingGap(t *testing.T) {
	t.Parallel()
	l := fleet()
	g := topology.Build(l)
	tr := path.New(l, g, locate.New(l, g, locate.Options{}))
	r := tr.Trace("2001:db8::1", "2001:db8::2")
	if r.ResultStatus() != "partial" || !strings.Contains(r.Reason, "IPv6 邻居绑定") {
		t.Fatal(r)
	}
	r = tr.Trace("198.51.100.10", "2001:db8::2")
	if r.ResultStatus() != "partial" || !strings.Contains(r.Reason, "地址族不同") || len(r.FromBranches) == 0 {
		t.Fatal(r)
	}
}

func TestTraceKeepsOverlappingScopesSeparate(t *testing.T) {
	t.Parallel()
	l := fleet()
	g := topology.Build(l)
	x := locate.New(l, g, locate.Options{})
	a, b := x.Locate("198.51.100.10"), x.Locate("198.51.100.11")
	a.NetworkScope, b.NetworkScope = "cloud-a", "cloud-b"
	trace := func() path.Result { return path.New(l, g, x).TraceLocations(a, b) }
	r := trace()
	if r.Status != path.Partial || len(r.Hops) != 0 || len(r.Routes) != 1 || r.Routes[0].Delivered || !strings.Contains(r.Routes[0].Stop.Reason, "运行转发表") {
		t.Fatalf("cross-scope shortcut: %+v", r)
	}
	core := l.Device("core")
	core.L3.Forwarding = []swtele.ForwardingTable{{Family: "ipv4", ObservedAt: core.Observed, Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{
		{Prefix: netip.MustParsePrefix("198.51.100.0/26"), Installed: swtele.Some(true), NextHops: []swtele.NextHop{{Action: "connected", Interface: "Vlan10"}}},
	}}}
	r = trace()
	if len(r.Routes) != 1 || r.Routes[0].Delivered || !strings.Contains(r.Routes[0].Stop.Reason, "跨范围") {
		t.Fatalf("same interface used to join overlapping networks: %+v", r)
	}
}

func TestTraceRequiresBothEndpointSamplesInOneWindow(t *testing.T) {
	t.Parallel()
	l := fleet()
	g := topology.Build(l)
	x := locate.New(l, g, locate.Options{})
	a, b := x.Locate("198.51.100.10"), x.Locate("198.51.100.11")
	for _, end := range []*locate.Location{&a, &b} {
		end.Access[0].ObservedAt = l.At
		end.Access[0].RoleObservedAt = l.At
	}
	for _, d := range l.Devices() {
		for _, dim := range []evidence.Dimension{swtele.DimSTP, swtele.DimInterfaces, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, l.At)
		}
	}
	tr := path.New(l, g, locate.New(l, g, locate.Options{MaxSkew: time.Minute}))
	if r := tr.TraceLocations(a, b); r.Status != path.Found {
		t.Fatalf("fresh physical path: %s", r.Reason)
	}
	core := l.Device("core")
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimSTP, swtele.DimNeighbors} {
		for _, at := range []time.Time{{}, l.At.Add(-2 * time.Hour)} {
			core.Collected[dim] = at
			if r := tr.TraceLocations(a, b); r.Status != path.Partial {
				t.Errorf("accepted %s evidence at %v", dim, at)
			}
		}
		core.Collected[dim] = l.At
		core.Coverage = core.Coverage.With(dim, evidence.StatusPartial)
		if r := tr.TraceLocations(a, b); r.Status != path.Partial {
			t.Errorf("accepted partial %s", dim)
		}
		core.Coverage = core.Coverage.With(dim, evidence.StatusComplete)
	}
	b.Access[0].ObservedAt = b.Access[0].ObservedAt.Add(2 * time.Hour)
	b.Access[0].RoleObservedAt = b.Access[0].ObservedAt
	if r := tr.TraceLocations(a, b); r.Status != path.Partial || !strings.Contains(r.Reason, "窗口") || len(r.Hops) == 0 {
		t.Fatalf("stale path: %+v", r)
	}
}
