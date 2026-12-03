package path_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

func TestForwardingAcrossVRFs(t *testing.T) {
	t.Parallel()
	l := fleet()
	a, b := l.Device("a1"), l.Device("a2")
	at := a.Observed
	depart, arrive := netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("203.0.113.9")
	table := func(vrf string, entries ...swtele.ForwardingEntry) swtele.ForwardingTable {
		return swtele.ForwardingTable{VRF: vrf, Family: "ipv4", Coverage: evidence.StatusComplete, ObservedAt: at, Entries: entries}
	}
	entry := func(prefix string, hops ...swtele.NextHop) swtele.ForwardingEntry {
		return swtele.ForwardingEntry{Prefix: netip.MustParsePrefix(prefix), Installed: swtele.Some(true), NextHops: hops}
	}
	terminal := func(d *swtele.Device, ip netip.Addr, svi, vrf string, vlan int) locate.Location {
		gw := locate.Gateway{Device: d.Name(), Mgmt: d.Identity.Mgmt.String(), Interface: svi, VRF: vrf, VLAN: vlan}
		port := locate.Port{Device: d.Name(), Mgmt: gw.Mgmt, Interface: "GE1/0/1", VLAN: vlan, ObservedAt: at, RoleObservedAt: at}
		return locate.Location{Query: ip.String(), IP: ip, Confidence: locate.Exact, Access: []locate.Port{port}, Gateways: []locate.Gateway{gw}}
	}
	addr := func(d *swtele.Device, port, vrf, prefix string) {
		i := d.Interfaces.Ensure(port)
		i.VRF, i.Addresses = vrf, []swtele.IfAddr{{Prefix: netip.MustParsePrefix(prefix)}}
	}
	addr(a, "Ethernet9", "backbone", "192.0.2.65/30")
	addr(b, "Ethernet9", "tenant", "192.0.2.66/30")
	link(a, "Ethernet9", b, "Ethernet9", "0000-0000-0a01", "0000-0000-0a02")
	src, dst := terminal(a, depart, "Vlan10", "blue", 10), terminal(b, arrive, "Vlan20", "tenant", 20)
	connected := swtele.NextHop{Action: "connected", Interface: "Ethernet9"}
	next := netip.MustParseAddr("192.0.2.66")
	recursive := swtele.NextHop{Action: "recursive", Address: next}
	drop := swtele.NextHop{Action: "discard"}
	leak := swtele.NextHop{Action: "lookup", VRF: "backbone"}
	a.L3.Forwarding = []swtele.ForwardingTable{
		table("blue", entry("0.0.0.0/0", drop), entry("203.0.113.0/24", leak)),
		table("backbone", entry("203.0.113.0/24", recursive), entry("192.0.2.64/30", connected)),
	}
	b.L3.Forwarding = []swtele.ForwardingTable{table("tenant", entry("203.0.113.0/24", swtele.NextHop{Action: "connected", Interface: "Vlan20"}))}
	tr := path.New(l, topology.Build(l), locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute}))
	trace := func() path.Result { return tr.TraceLocations(src, dst) }
	r := trace()
	if r.Status != path.Found || len(r.Routes) != 1 || !r.Routes[0].Delivered || len(r.Routes[0].Steps) != 4 || r.Routes[0].Steps[3].VRF != "tenant" || r.Routes[0].Steps[2].Lookup != next {
		t.Fatalf("VRF leak and recursive route: %+v", r)
	}
	// An identically addressed interface elsewhere cannot replace the
	// routed interface physically present at the far end of Ethernet9.
	other := l.Device("a3")
	addr(b, "Ethernet9", "tenant", "192.0.2.69/30")
	addr(other, "Ethernet8", "backbone", "192.0.2.66/30")
	other.L3.Forwarding = []swtele.ForwardingTable{table("backbone", entry("0.0.0.0/0", drop))}
	if r = trace(); len(r.Routes) != 1 || r.Routes[0].Stop.Device != a.Name() || !strings.Contains(r.Routes[0].Stop.Reason, next.String()) {
		t.Fatalf("followed a conflicting subnet through another device: %+v", r.Routes)
	}
	addr(b, "Ethernet9", "tenant", "192.0.2.66/30")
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
	tr := path.New(l, g, locate.New(l, g, locate.Options{MaxSkew: time.Minute}))
	if r := tr.TraceLocations(a, b); r.Status != path.Found {
		t.Fatalf("fresh physical path: %s", r.Reason)
	}
	b.Access[0].ObservedAt = b.Access[0].ObservedAt.Add(2 * time.Hour)
	b.Access[0].RoleObservedAt = b.Access[0].ObservedAt
	if r := tr.TraceLocations(a, b); r.Status != path.Partial || !strings.Contains(r.Reason, "窗口") || len(r.Hops) == 0 {
		t.Fatalf("stale path: %+v", r)
	}
}
