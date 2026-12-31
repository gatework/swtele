package path_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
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

func port(d *swtele.Device, name string, sp *swtele.Switchport) {
	i := d.Interfaces.Ensure(name)
	i.Kind, i.Oper, i.Switching = swtele.KindPhysical, swtele.StateUp, sp
}

func trunk(vlans ...int) *swtele.Switchport {
	var allowed set.Builder[int]
	for _, v := range vlans {
		allowed.Add(v, v)
	}
	return &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: swtele.Some(1), Allowed: new(allowed.Build())}
}

func access(vlan int) *swtele.Switchport {
	return &swtele.Switchport{Mode: swtele.ModeAccess, PVID: swtele.Some(vlan)}
}

func link(a *swtele.Device, ap string, b *swtele.Device, bp string, chA, chB string) {
	a.Neighbors = append(a.Neighbors, swtele.Neighbor{LocalPort: ap, System: b.Identity.Name, Port: bp, ChassisMAC: mac(chB)})
	b.Neighbors = append(b.Neighbors, swtele.Neighbor{LocalPort: bp, System: a.Identity.Name, Port: ap, ChassisMAC: mac(chA)})
}

// fleet: a1 (pc1, VLAN 10) and a2 (pc2, VLAN 10; pc3, VLAN 20) hang off
// core, which routes VLANs 10 and 20. The a2 uplink carries only 10 and
// 20; a third switch a3 (pc4, VLAN 30) has an uplink that does not
// allow 30.
func fleet() *ledger.Ledger {
	core := sw("core", "192.0.2.1", "0000-0000-0c01")
	a1 := sw("a1", "192.0.2.2", "0000-0000-0a01")
	a2 := sw("a2", "192.0.2.3", "0000-0000-0a02")
	a3 := sw("a3", "192.0.2.4", "0000-0000-0a03")
	port(core, "XGE1/0/1", trunk(10, 20, 30))
	port(core, "XGE1/0/2", trunk(10, 20))
	port(core, "XGE1/0/3", trunk(30))
	port(a1, "XGE1/0/49", trunk(10, 20))
	port(a2, "XGE1/0/49", trunk(10, 20))
	port(a3, "XGE1/0/49", trunk(10))
	port(a1, "GE1/0/1", access(10))
	port(a2, "GE1/0/1", access(10))
	port(a2, "GE1/0/2", access(20))
	port(a3, "GE1/0/1", access(30))
	link(core, "XGE1/0/1", a1, "XGE1/0/49", "0000-0000-0c01", "0000-0000-0a01")
	link(core, "XGE1/0/2", a2, "XGE1/0/49", "0000-0000-0c01", "0000-0000-0a02")
	link(core, "XGE1/0/3", a3, "XGE1/0/49", "0000-0000-0c01", "0000-0000-0a03")
	for n, pfx := range []string{"198.51.100.1/26", "198.51.100.65/26", "198.51.100.129/26"} {
		svi := core.Interfaces.Ensure([]string{"Vlan10", "Vlan20", "Vlan30"}[n])
		svi.Kind, svi.Oper = swtele.KindSVI, swtele.StateUp
		svi.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix(pfx), Primary: true}}
	}
	hosts := []struct {
		ip, mac string
		vlan    int
		on      *swtele.Device
		port    string
		upl     string
	}{
		{"198.51.100.10", "aaaa-0000-0001", 10, a1, "GE1/0/1", "XGE1/0/1"},
		{"198.51.100.11", "aaaa-0000-0002", 10, a2, "GE1/0/1", "XGE1/0/2"},
		{"198.51.100.76", "aaaa-0000-0003", 20, a2, "GE1/0/2", "XGE1/0/2"},
		{"198.51.100.141", "aaaa-0000-0004", 30, a3, "GE1/0/1", "XGE1/0/3"},
	}
	for _, h := range hosts {
		m := mac(h.mac)
		core.L3.ARP = append(core.L3.ARP, swtele.ARPEntry{IP: netip.MustParseAddr(h.ip), MAC: m, VLAN: h.vlan, Interface: "Vlan10"})
		core.L2.MACs = append(core.L2.MACs, swtele.MACEntry{MAC: m, VLAN: h.vlan, Port: h.upl, Kind: swtele.MACDynamic})
		h.on.L2.MACs = append(h.on.L2.MACs, swtele.MACEntry{MAC: m, VLAN: h.vlan, Port: h.port, Kind: swtele.MACDynamic})
	}
	devices := []*swtele.Device{core, a1, a2, a3}
	for _, d := range devices {
		d.L2.STP.Enabled = swtele.Some(false)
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

func names(hops []path.Hop) []string {
	var out []string
	for _, h := range hops {
		out = append(out, h.Name+":"+h.In+">"+h.Out)
	}
	return out
}

func TestTrace(t *testing.T) {
	t.Parallel()
	l := fleet()
	g := topology.Build(l)
	tr := path.New(l, g, locate.New(l, g, locate.Options{}))

	same := tr.Trace("198.51.100.10", "198.51.100.11")
	want := []string{"a1:GE1/0/1>XGE1/0/49", "core:XGE1/0/1>XGE1/0/2", "a2:XGE1/0/49>GE1/0/1"}
	if same.Status != path.Found || len(same.Hops) != 3 || names(same.Hops)[0] != want[0] || names(same.Hops)[1] != want[1] || names(same.Hops)[2] != want[2] {
		t.Errorf("same VLAN %s %v %s", same.Status, names(same.Hops), same.Reason)
	}
	if mapped := tr.Trace("::ffff:198.51.100.10", "::ffff:198.51.100.11"); mapped.Status != same.Status || len(mapped.Hops) != len(same.Hops) {
		t.Errorf("mapped IPv4 endpoints: %s %v", mapped.Status, names(mapped.Hops))
	}

	// VLAN 10 to 20: up to core, routed there, down to a2.
	// Only a1 lacks STP evidence. Its uplink is the unchecked ingress at
	// core on the outbound path, and at a1 when tracing in reverse.
	l.Device("a1").L2.STP = swtele.STP{Mode: "rstp", Enabled: swtele.Some(true), Ports: []swtele.STPPort{{Port: "GE1/0/1", State: "forwarding"}}}
	routed := tr.Trace("198.51.100.10", "198.51.100.76")
	if routed.Status != path.Found || len(routed.Hops) != 3 || !routed.Hops[1].Routed || !routed.Hops[1].Unchecked ||
		routed.Hops[1].InVLAN != 10 || routed.Hops[1].VLAN != 20 || routed.Hops[2].Unchecked {
		t.Errorf("routed %s %v %s", routed.Status, routed.Hops, routed.Reason)
	}
	reverse := tr.Trace("198.51.100.76", "198.51.100.10")
	if len(reverse.Hops) != 3 || reverse.Hops[1].Unchecked || reverse.Hops[1].InVLAN != 20 ||
		reverse.Hops[1].VLAN != 10 || !reverse.Hops[2].Unchecked {
		t.Errorf("reverse %s %v", reverse.Status, reverse.Hops)
	}

	// VLAN 30 is not allowed on a3's uplink.
	if p := tr.Trace("198.51.100.141", "198.51.100.10"); p.Status != path.Partial {
		t.Errorf("pruned VLAN %s %v", p.Status, names(p.Hops))
	}
	if p := tr.Trace("203.0.113.9", "198.51.100.10"); p.Status != path.Unlocated {
		t.Errorf("unknown end %s", p.Status)
	}
	a1 := l.Device("a1")
	a1.Interfaces.Get("GE1/0/1").Switching = nil
	if p := tr.Trace("198.51.100.10", "198.51.100.11"); p.Status != path.Unlocated || p.From.Confidence != locate.Candidate || len(p.Hops) != 0 || !strings.Contains(p.Reason, "a1 GE1/0/1") {
		t.Errorf("candidate end: %+v", p)
	}
	a1.Interfaces.Get("GE1/0/1").Switching = access(10)
	a2 := l.Device("a2")
	a2.L2.MACs = append(a2.L2.MACs, swtele.MACEntry{MAC: mac("aaaa-0000-0001"), Port: "GE1/0/1", VLAN: 10, Kind: swtele.MACDynamic})
	l = ledger.New("ambiguous", l.At, l.Devices())
	g = topology.Build(l)
	tr = path.New(l, g, locate.New(l, g, locate.Options{}))
	if p := tr.Trace("198.51.100.10", "198.51.100.11"); p.Status != path.Partial || p.From.Confidence != locate.Ambiguous || len(p.FromBranches) != 2 || len(p.Hops) != 0 {
		t.Errorf("ambiguous end: %+v", p)
	}
}

// Both leaves learn the same MAC and have a local SVI. The two access segments
// survive, without treating the other leaf as an intervening hop.
func TestRedundantAccessBranches(t *testing.T) {
	t.Parallel()
	l := fleet()
	g := topology.Build(l)
	tr := path.New(l, g, locate.New(l, g, locate.Options{}))
	src := locate.Location{Confidence: locate.Ambiguous,
		Access: []locate.Port{
			{Device: "a1", Mgmt: "192.0.2.2", Interface: "Po7", VLAN: 10},
			{Device: "a2", Mgmt: "192.0.2.3", Interface: "Po7", VLAN: 10},
		},
		Gateways: []locate.Gateway{
			{Device: "a2", Mgmt: "192.0.2.3", Interface: "Vlan10", VLAN: 10},
			{Device: "a1", Mgmt: "192.0.2.2", Interface: "Vlan10", VLAN: 10},
		},
	}
	dst := locate.Location{Confidence: locate.Shared,
		Access:   []locate.Port{{Device: "a2", Mgmt: "192.0.2.3", Interface: "GE1/0/2", VLAN: 20}},
		Gateways: []locate.Gateway{{Device: "core", Mgmt: "192.0.2.1", Interface: "Vlan20", VLAN: 20}},
	}
	p := tr.TraceLocations(src, dst)
	if p.Status != path.Partial || len(p.Hops) != 0 || len(p.FromBranches) != 2 || len(p.ToBranches) != 1 {
		t.Fatalf("status %s, hops %v, branches %d/%d", p.Status, p.Hops, len(p.FromBranches), len(p.ToBranches))
	}
	for _, br := range p.FromBranches {
		if br.Gateway == nil || br.Gateway.Mgmt != br.Access.Mgmt || len(br.Hops) != 1 || br.Reason != "" ||
			br.Hops[0].In != "Po7" || br.Hops[0].Out != "Vlan10" || !br.Hops[0].Routed {
			t.Errorf("source branch %+v", br)
		}
	}
	br := p.ToBranches[0]
	if len(br.Hops) != 2 || br.Hops[0].In != "Vlan20" || br.Hops[1].Out != "GE1/0/2" || br.Reason != "" {
		t.Errorf("destination branch %+v", br)
	}
	if rev := tr.TraceLocations(dst, src); rev.Status != path.Partial || len(rev.ToBranches) != 2 ||
		rev.ToBranches[1].Hops[0].In != "Vlan10" || rev.ToBranches[1].Hops[0].Out != "Po7" {
		t.Errorf("reverse trace %+v", rev)
	}

	// A scope conflict may leave exactly one observed port. Even when a
	// topology path exists to that port, the endpoint identity is disputed.
	conflict := dst
	conflict.Confidence = locate.Ambiguous
	if r := tr.TraceLocations(dst, conflict); r.Status != path.Partial || len(r.Hops) != 0 ||
		len(r.ToBranches) != 1 || r.ToBranches[0].Access.Interface != "GE1/0/2" || !strings.Contains(r.Reason, "作用域") {
		t.Errorf("scope conflict %+v", r)
	}

	// Both potential gateways are remote from a3. Neither can be assigned.
	src.Confidence = locate.Exact
	src.Access = []locate.Port{{Device: "a3", Mgmt: "192.0.2.4", Interface: "GE1/0/1", VLAN: 10}}
	p = tr.TraceLocations(src, dst)
	if p.Status != path.Partial || len(p.FromBranches) != 1 || p.FromBranches[0].Gateway != nil ||
		p.FromBranches[0].Reason == "" || len(p.ToBranches) != 1 || len(p.ToBranches[0].Hops) != 2 {
		t.Errorf("nonlocal gateways %+v", p)
	}
}

func TestTraceRespectsSTP(t *testing.T) {
	t.Parallel()
	l := fleet()
	g := topology.Build(l)
	tr := path.New(l, g, locate.New(l, g, locate.Options{}))
	l.Device("core").L2.STP = swtele.STP{Mode: "rstp"}
	trace := func() path.Result { return tr.Trace("198.51.100.10", "198.51.100.11") }
	p := trace()
	if p.Status != path.Found || len(p.Hops) != 3 || !p.Hops[1].Unchecked {
		t.Fatalf("missing STP evidence: %s, %v", p.Status, p.Hops)
	}
	core := l.Device("core")
	core.Interfaces.Get("XGE1/0/2").Aggregate = "Bridge-Aggregation1"
	core.L2.STP.Ports = []swtele.STPPort{{Port: "Bridge-Aggregation1", State: "discarding"}}
	if p := trace(); p.Status != path.Partial || len(p.Hops) != 0 {
		t.Errorf("STP-discarding aggregate: %s, %v", p.Status, p.Hops)
	}
	core.L2.STP.Ports = nil
	for _, d := range l.Devices() {
		d.L2.STP.Enabled = swtele.Some(false)
	}
	p = trace()
	if p.Status != path.Found || len(p.Hops) != 3 || !p.Hops[2].Unchecked {
		t.Fatalf("missing aggregate: %s, %v", p.Status, p.Hops)
	}
	port(core, "Bridge-Aggregation1", trunk(10, 20))
	if p := trace(); p.ResultStatus() != "partial" || len(p.Hops) != 3 || !p.Hops[2].Unchecked {
		t.Fatalf("missing member selection: %+v", p)
	}
	core.Aggregates = []swtele.Aggregate{{Name: "Bridge-Aggregation1", Members: []swtele.AggMember{{Port: "XGE1/0/2"}}}}
	if p := trace(); p.Status != path.Partial || len(p.Hops) != 0 {
		t.Fatalf("unselected member forwarded: %+v", p)
	}
	core.Aggregates[0].Members[0].Selected = true
	p = trace()
	if p.Status != path.Found || len(p.Hops) != 3 || p.Hops[1].Unchecked || p.Hops[2].Unchecked {
		t.Errorf("checked carriage: %s, %v", p.Status, p.Hops)
	}
}

func TestTraceDeviceOwnersWithDuplicateNames(t *testing.T) {
	t.Parallel()
	base := fleet()
	a, b := base.Device("a1"), base.Device("a2")
	a.Identity.Name, b.Identity.Name = "duplicate", "duplicate"
	l := ledger.New("scoped", base.At, base.Devices())
	g := topology.Build(l)
	x := locate.New(l, g, locate.Options{})
	src, dst := x.Locate(a.Identity.Mgmt.String()), x.Locate(b.Identity.Mgmt.String())
	got := path.New(l, g, x).TraceLocations(src, dst)
	if got.Status == path.Unlocated || len(src.Owners) != 1 || len(dst.Owners) != 1 {
		t.Fatalf("unique owned addresses: %+v", got)
	}
}

func TestTraceDefaultVRFSpellings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, dst, sviVRF string
		routed            bool
		want              path.Status
	}{
		{"same VLAN", "198.51.100.11", "", false, path.Found},
		{"different VLANs", "198.51.100.76", "", true, path.Found},
		{"implicit VRF from SVI", "198.51.100.11", "blue", false, path.Partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := fleet()
			core := base.Device("core")
			core.Interfaces.Get("Vlan10").VRF = tc.sviVRF
			core.L3.ARP[1].VRF = "default"
			core.L3.ARP[2].VRF, core.L3.ARP[2].Interface = "default", "Vlan20"
			l := ledger.New("vrf", base.At, base.Devices())
			g := topology.Build(l)
			tr := path.New(l, g, locate.New(l, g, locate.Options{}))
			src, dst := "198.51.100.10", tc.dst
			for range 2 {
				r := tr.Trace(src, dst)
				if r.Status != tc.want || r.GatewayUnchecked != tc.routed {
					t.Fatalf("%s to %s: %s, unchecked gateway %v, %s", src, dst, r.Status, r.GatewayUnchecked, r.Reason)
				}
				if tc.want == path.Found && (len(r.Hops) != 3 || r.Hops[1].Routed != tc.routed) {
					t.Errorf("unexpected gateway traversal: %+v", r.Hops)
				}
				src, dst = dst, src
			}
		})
	}
}

func TestTraceDeviceUplinkWindow(t *testing.T) {
	t.Parallel()
	a := sw("a", "192.0.2.1", "0200-0000-0001")
	b := sw("b", "192.0.2.2", "0200-0000-0002")
	c := sw("c", "192.0.2.3", "0200-0000-0003")
	port(a, "GE1/0/1", access(10))
	port(b, "GE1/0/1", access(10))
	port(b, "GE1/0/2", access(10))
	port(c, "GE1/0/1", access(10))
	link(a, "GE1/0/1", b, "GE1/0/1", "0200-0000-0001", "0200-0000-0002")
	link(c, "GE1/0/1", b, "GE1/0/2", "0200-0000-0003", "0200-0000-0002")
	i := a.Interfaces.Get("GE1/0/1")
	i.MAC = mac("0200-0000-0011")
	c.Interfaces.Get("GE1/0/1").Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix("198.51.100.2/24")}}
	devices := []*swtele.Device{a, b, c}
	for _, d := range devices {
		d.L2.STP.Enabled = swtele.Some(false)
		d.Observe(swtele.DimSTP, evidence.StatusComplete)
		d.Collect(swtele.DimSTP, a.Observed)
		d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
		d.Collect(swtele.DimInterfaces, a.Observed)
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
		d.Collect(swtele.DimNeighbors, a.Observed)
	}
	a.Collect(swtele.DimInterfaces, a.Observed)
	c.Collect(swtele.DimAddresses, a.Observed.Add(40*time.Second))
	for _, want := range []path.Status{path.Found, path.Partial} {
		l := ledger.New("uplink", a.Observed, devices)
		g := topology.Build(l)
		tr := path.New(l, g, locate.New(l, g, locate.Options{MaxSkew: time.Minute}))
		src, dst := i.MAC.String(), "198.51.100.2"
		for range 2 {
			r := tr.Trace(src, dst)
			if len(r.From.Access) != 1 || len(r.To.Access) != 1 || len(r.Hops) != 1 || r.Status != want {
				t.Errorf("%s to %s: want %s, got %s %s", src, dst, want, r.Status, r.Reason)
			}
			src, dst = dst, src
		}
		// Each device still has a valid attachment, but the two span 80s.
		a.Collect(swtele.DimNeighbors, a.Observed.Add(-40*time.Second))
	}
}
