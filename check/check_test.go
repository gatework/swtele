package check_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

func dev(at time.Time) *swtele.Device {
	d := swtele.New(device.Device{Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimOptics, swtele.DimCounters, swtele.DimStack, swtele.DimMAD} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	return d
}

func run(t *testing.T, d, prev *swtele.Device) map[assess.RuleID]int {
	t.Helper()
	cat, err := check.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := assess.NewEngine(cat, assess.Policy{}, assess.Options{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New("t", d.Observed, []*swtele.Device{d})
	a, err := eng.Run(t.Context(), &check.Target{Ledger: l, Graph: topology.Build(l), Device: d, Prev: prev}, check.Coverage(d.Coverage))
	if err != nil {
		t.Fatal(err)
	}
	out := map[assess.RuleID]int{}
	for _, f := range a.Findings {
		out[f.Rule]++
	}
	return out
}

func TestRules(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	prev, now := dev(t0), dev(t0.Add(time.Hour))
	for _, d := range []*swtele.Device{prev, now} {
		d.Stack = &swtele.Stack{Kind: swtele.StackIRF, Members: []swtele.Member{{ID: 1}, {ID: 2}}, MAD: &swtele.MAD{}}
	}
	th := swtele.Thresholds{LowAlarm: swtele.Some(-13.0), LowWarn: swtele.Some(-10.0)}
	set := func(d *swtele.Device, name string, crc, pkts uint64, rx float64) {
		i := d.Interfaces.Ensure(name)
		i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
		i.Counters.CRC, i.Counters.In.Packets = swtele.Some(crc), swtele.Some(pkts)
		i.Optics = &swtele.Transceiver{Present: true, Lanes: []swtele.Lane{{Index: 1, RxPower: swtele.Reading{Value: swtele.Some(rx), Th: th}}}}
	}
	set(prev, "GE1/0/1", 100, 1_000_000, -5) // CRC grows by 500
	set(now, "GE1/0/1", 600, 2_000_000, -5)
	set(prev, "GE1/0/2", 900, 1_000_000, -5) // counters cleared: no growth
	set(now, "GE1/0/2", 3, 10, -40)          // dark while up
	// A down port with a dark, overheating module raises nothing.
	down := now.Interfaces.Ensure("GE1/0/3")
	down.Kind, down.Oper = swtele.KindPhysical, swtele.StateDown
	down.Optics = &swtele.Transceiver{Present: true, Temp: swtele.Reading{Value: swtele.Some(99.0), Th: swtele.Thresholds{HighAlarm: swtele.Some(70.0)}},
		Lanes: []swtele.Lane{{Index: 1, RxPower: swtele.Reading{Value: swtele.Some(-40.0), Th: th}}}}
	got := run(t, now, prev)
	want := map[assess.RuleID]int{"counters.error_growth": 1, "optics.rx_power": 1, "optics.module": 0, "stack.mad_disabled": 1}
	for id, n := range want {
		if got[id] != n {
			t.Errorf("%s = %d, want %d (all %v)", id, got[id], n, got)
		}
	}

	// Without a previous batch the growth rule has nothing to compare.
	if got := run(t, now, nil); got["counters.error_growth"] != 0 {
		t.Errorf("growth without previous batch: %v", got)
	}
}

func TestInsufficientEvidence(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(0, 0))
	d.Observe(swtele.DimOptics, evidence.StatusPartial)
	i := d.Interfaces.Ensure("GE1/0/1")
	i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
	i.Optics = &swtele.Transceiver{Present: true, Lanes: []swtele.Lane{{Index: 1, RxPower: swtele.Reading{Value: swtele.Some(-40.0)}}}}
	if got := run(t, d, nil); got["optics.rx_power"] != 0 {
		t.Errorf("rule ran on partial evidence: %v", got)
	}
}

func TestLinkConsistency(t *testing.T) {
	t.Parallel()
	at := time.Unix(0, 0)
	mk := func(name, mgmt, chassis string) *swtele.Device {
		d := swtele.New(device.Device{Name: name, Mgmt: netip.MustParseAddr(mgmt)}, at)
		d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
		m, _ := swtele.ParseMAC(chassis)
		d.Stack = &swtele.Stack{Kind: swtele.StackIRF, MAC: m}
		return d
	}
	a, b := mk("a", "192.0.2.1", "0000-0000-0a01"), mk("b", "192.0.2.2", "0000-0000-0b01")
	vlans := func(lo, hi int) *set.Set[int] {
		return new(set.New(set.Range[int]{Min: lo, Max: hi}))
	}
	// Two members of one aggregate per side; the aggregates disagree on
	// VLANs 30-40, and member 2 disagrees on MTU.
	for _, x := range []struct {
		d       *swtele.Device
		agg     string
		allowed *set.Set[int]
	}{{a, "BAGG1", vlans(10, 40)}, {b, "BAGG9", vlans(10, 29)}} {
		agg := x.d.Interfaces.Ensure(x.agg)
		agg.Kind, agg.Oper = swtele.KindAggregate, swtele.StateUp
		agg.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, Allowed: x.allowed}
		for n, p := range []string{"XGE1/0/1", "XGE1/0/2"} {
			i := x.d.Interfaces.Ensure(p)
			i.Kind, i.Oper, i.Aggregate, i.MTU = swtele.KindPhysical, swtele.StateUp, x.agg, swtele.Some(1500)
			switch {
			case x.d == b && n == 1:
				i.MTU = swtele.Some(9216) // non-jumbo 1500 facing jumbo: reported
			case x.d == b:
				i.MTU = swtele.Some(1518) // frame length vs MTU: tolerated
			}
		}
	}
	for _, p := range []string{"XGE1/0/1", "XGE1/0/2"} {
		a.Neighbors = append(a.Neighbors, swtele.Neighbor{LocalPort: p, System: "b", Port: p, ChassisMAC: b.Stack.MAC})
		b.Neighbors = append(b.Neighbors, swtele.Neighbor{LocalPort: p, System: "a", Port: p, ChassisMAC: a.Stack.MAC})
	}
	cat, err := check.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := assess.NewEngine(cat, assess.Policy{}, assess.Options{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New("t", at, []*swtele.Device{a, b})
	var selected func(*swtele.Device) bool
	findings := func() map[assess.RuleID][]assess.Finding {
		g := topology.Build(l)
		got := map[assess.RuleID][]assess.Finding{}
		for _, d := range l.Devices() {
			if selected != nil && !selected(d) {
				continue
			}
			res, err := eng.Run(t.Context(), &check.Target{Ledger: l, Graph: g, Device: d, Selected: selected}, check.Coverage(d.Coverage))
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range res.Findings {
				got[f.Rule] = append(got[f.Rule], f)
			}
		}
		return got
	}
	got := findings()
	if fs := got["link.allowed_vlans"]; len(fs) != 1 || fs[0].Subject.String() != "device:a/interface:BAGG1" {
		t.Errorf("allowed vlans %+v", fs)
	} else if fs[0].Detail != "对端 b BAGG9；仅本端允许 30-40" {
		t.Errorf("detail %q", fs[0].Detail)
	}
	if fs := got["link.mtu_mismatch"]; len(fs) != 1 {
		t.Errorf("mtu %+v", fs)
	}

	for _, d := range []*swtele.Device{a, b} {
		selected = func(end *swtele.Device) bool { return end == d }
		single := findings()
		for _, id := range []assess.RuleID{"link.allowed_vlans", "link.mtu_mismatch"} {
			if fs := single[id]; len(fs) != 1 || fs[0].Subject.Parts()[0].Key != d.Name() {
				t.Fatalf("select %s: %s = %+v", d.Name(), id, fs)
			}
		}
	}
	selected = nil

	// A missing list is inconclusive. A known difference of just VLAN 1 is low severity.
	left, right := a.Interfaces.Get("BAGG1").Switching, b.Interfaces.Get("BAGG9").Switching
	left.Allowed, right.Allowed = vlans(1, 1), nil
	if fs := findings()["link.allowed_vlans"]; len(fs) != 0 {
		t.Errorf("unknown remote VLANs: %+v", fs)
	}
	right.Allowed = &set.Set[int]{}
	if fs := findings()["link.allowed_vlans"]; len(fs) != 1 || fs[0].Severity != assess.SeverityLow {
		t.Errorf("VLAN 1 only: %+v", fs)
	}

	// Only b receives the discrepant PVID and weak light.
	ap, bp := a.Interfaces.Get("XGE1/0/1"), b.Interfaces.Get("XGE1/0/1")
	ap.Duplex, bp.Duplex = swtele.DuplexFull, swtele.DuplexHalf
	if fs := findings()["link.speed_mismatch"]; len(fs) != 1 {
		t.Fatalf("duplex without measured speeds: %+v", fs)
	}
	bp.Aggregate, bp.Switching = "", &swtele.Switchport{PVID: swtele.Some(20)}
	b.Neighbors[0].PVID = swtele.Some(10)
	a.Observe(swtele.DimOptics, evidence.StatusComplete)
	b.Observe(swtele.DimOptics, evidence.StatusComplete)
	ap.Optics = &swtele.Transceiver{Present: true, Lanes: []swtele.Lane{{Index: 1, TxPower: swtele.Reading{Value: swtele.Some(-1.0)}}}}
	bp.Optics = &swtele.Transceiver{Present: true, Lanes: []swtele.Lane{{Index: 1, RxPower: swtele.Reading{Value: swtele.Some(-16.0)}}}}
	got = findings()
	for _, id := range []assess.RuleID{"link.pvid_mismatch", "optics.link_loss"} {
		if fs := got[id]; len(fs) != 1 || fs[0].Subject.String() != "device:b/interface:XGE1/0/1" {
			t.Errorf("directional %s: %+v", id, fs)
		}
	}
	a.Observe(swtele.DimOptics, evidence.StatusPartial)
	if fs := findings()["optics.link_loss"]; len(fs) != 0 {
		t.Errorf("remote optics partial: %+v", fs)
	}
	b.Observe(swtele.DimInterfaces, evidence.StatusPartial)
	got = findings()
	if len(got["link.allowed_vlans"])+len(got["link.mtu_mismatch"]) != 0 {
		t.Errorf("remote interfaces partial: %+v", got)
	}
	a.Neighbors = a.Neighbors[:1]
	if fs := findings()["link.one_way"]; len(fs) != 1 || fs[0].Subject.String() != "device:b/interface:XGE1/0/2" {
		t.Errorf("one-way should report once at observer: %+v", fs)
	}
	a.Observe(swtele.DimNeighbors, evidence.StatusPartial)
	if fs := findings()["link.one_way"]; len(fs) != 0 {
		t.Errorf("partial remote neighbors: %+v", fs)
	}
}

func TestDirectionalCounterEvidence(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	prev, now := dev(at), dev(at.Add(time.Hour))
	for _, d := range []*swtele.Device{prev, now} {
		i := d.Interfaces.Ensure("GE1/0/1")
		i.Kind = swtele.KindPhysical
		i.Counters.Out.Errors = swtele.Some[uint64](0)
		i.Counters.In.Packets = swtele.Some[uint64](0)
		i.Counters.Out.Packets = swtele.Some[uint64](0)
	}
	c := &now.Interfaces.Get("GE1/0/1").Counters
	c.Out.Errors, c.Out.Packets, c.In.Packets = swtele.Some[uint64](11), swtele.Some[uint64](100), swtele.Some[uint64](1e9)
	if got := run(t, now, prev)["counters.error_growth"]; got != 1 {
		t.Errorf("outbound growth with a busy inbound direction = %d findings", got)
	}
	c.SinceClear = swtele.Some(15 * time.Minute)
	if got := run(t, now, prev)["counters.error_growth"]; got != 0 {
		t.Errorf("clear with a higher new total = %d findings", got)
	}
	c.SinceClear = swtele.Some(time.Hour)
	if got := run(t, now, prev)["counters.error_growth"]; got != 1 {
		t.Errorf("clear at baseline = %d findings", got)
	}
	now.Collect(swtele.DimCounters, at)
	if got := run(t, now, prev)["counters.error_growth"]; got != 0 {
		t.Errorf("new batch with old counter sample = %d findings", got)
	}
}

func TestLACPRequiresInterfaceEvidence(t *testing.T) {
	t.Parallel()
	d := dev(time.Unix(0, 0))
	d.Observe(swtele.DimAggregates, evidence.StatusComplete)
	d.Interfaces.Ensure("Gi1/0/1").Oper = swtele.StateUp
	d.Aggregates = []swtele.Aggregate{{Name: "Po1", Mode: swtele.AggLACP, Members: []swtele.AggMember{{Port: "Gi1/0/1", Flags: "A"}}}}
	if n := run(t, d, nil)["lag.lacp_state"]; n != 1 {
		t.Fatalf("complete evidence: %d findings", n)
	}
	d.Observe(swtele.DimInterfaces, evidence.StatusPartial)
	if n := run(t, d, nil)["lag.lacp_state"]; n != 0 {
		t.Fatalf("partial evidence: %d findings", n)
	}
}

func TestStackEvidence(t *testing.T) {
	t.Parallel()
	before := dev(time.Unix(100, 0))
	now := dev(before.Observed.Add(time.Hour))
	now.Observe(swtele.DimAggregates, evidence.StatusComplete)
	before.Stack = &swtele.Stack{Kind: swtele.StackIRF, Members: []swtele.Member{{ID: 1}, {ID: 2}, {ID: 3}}}
	now.Stack = &swtele.Stack{Kind: swtele.StackIRF, Members: []swtele.Member{{ID: 1}, {ID: 2}}, Links: []swtele.StackLink{
		{Member: 1, Port: 1, Interface: "XGE1/0/1", State: swtele.StateUp},
		{Member: 1, Port: 1, Interface: "XGE1/0/2", State: swtele.StateUnknown},
	}}
	now.Aggregates = []swtele.Aggregate{{Name: "BAGG1", Members: []swtele.AggMember{{Port: "port1"}, {Port: "port2"}}}}
	got := run(t, now, before)
	if got["stack.member_lost"] != 1 || got["stack.link"] != 0 || got["lag.same_member"] != 0 || got["stack.mad_disabled"] != 0 {
		t.Fatalf("stack evidence: %v", got)
	}
	before.Observe(swtele.DimStack, evidence.StatusPartial)
	if got := run(t, now, before); got["stack.member_lost"] != 0 {
		t.Fatalf("compared an incomplete stack: %v", got)
	}
}

func TestPeerEvidence(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0)
	now, prev := dev(at), dev(at.Add(-time.Hour))
	now.Observe(swtele.DimOSPF, evidence.StatusComplete)
	now.Observe(swtele.DimBGP, evidence.StatusPartial)
	prev.Observe(swtele.DimOSPF, evidence.StatusComplete)
	now.Collect(swtele.DimOSPF, now.Observed)
	prev.Collect(swtele.DimOSPF, prev.Observed)
	now.L3.Peers = []swtele.Peer{
		{Proto: swtele.ProtoOSPF, Address: netip.MustParseAddr("192.0.2.2"), State: "Full", Established: true, Up: swtele.Some(time.Minute)},
		{Proto: swtele.ProtoBGP, Address: netip.MustParseAddr("192.0.2.3"), State: "Idle"},
	}
	prev.L3.Peers = []swtele.Peer{{Proto: swtele.ProtoOSPF, Address: netip.MustParseAddr("192.0.2.4")}}
	got := run(t, now, prev)
	if got["routing.peer_recent"] != 1 || got["routing.peer_down"] != 0 || got["routing.peer_lost"] != 1 {
		t.Fatalf("per-protocol coverage = %v", got)
	}
	now.Collect(swtele.DimOSPF, prev.Observed)
	if got := run(t, now, prev); got["routing.peer_lost"] != 0 {
		t.Fatalf("peer reported lost without a later observation: %v", got)
	}
}

func TestPeerLostRequiresSameAddressFamily(t *testing.T) {
	t.Parallel()
	now, prev := dev(time.Unix(9000, 0)), dev(time.Unix(7200, 0))
	for _, d := range []*swtele.Device{now, prev} {
		d.Observe(swtele.DimBGP, evidence.StatusComplete)
		d.Collect(swtele.DimBGP, d.Observed)
	}
	prev.L3.Peers = []swtele.Peer{{Proto: swtele.ProtoBGP, Family: "ipv6", Address: netip.MustParseAddr("2001:db8::1")}}
	now.L3.PeerTables = []swtele.PeerTable{{Proto: swtele.ProtoBGP, Family: "ipv4"}}
	if n := run(t, now, prev)["routing.peer_lost"]; n != 0 {
		t.Fatalf("IPv4 summary reported %d lost IPv6 peers", n)
	}
	now.L3.PeerTables[0].Family = "ipv6"
	if n := run(t, now, prev)["routing.peer_lost"]; n != 1 {
		t.Fatalf("observed empty IPv6 summary reported %d lost peers", n)
	}
}

func TestLostOSPFProcess(t *testing.T) {
	t.Parallel()
	now, prev := dev(time.Unix(9000, 0)), dev(time.Unix(7200, 0))
	for _, d := range []*swtele.Device{now, prev} {
		d.Observe(swtele.DimOSPF, evidence.StatusComplete)
		d.Collect(swtele.DimOSPF, d.Observed)
	}
	peer := swtele.Peer{Proto: swtele.ProtoOSPF, Process: "10", Address: netip.MustParseAddr("192.0.2.2")}
	prev.L3.Peers = []swtele.Peer{peer}
	now.L3.PeerTables = []swtele.PeerTable{{Proto: swtele.ProtoOSPF, Family: "ipv4", Process: "10"}}
	peer.Process = "20"
	now.L3.Peers = []swtele.Peer{peer}
	if n := run(t, now, prev)["routing.peer_lost"]; n != 1 {
		t.Fatal(n)
	}
	now.L3.Peers[0].Process = "10"
	now.L3.Peers[0].Family = "ipv4"
	now.L3.Peers[0].VRF = "default"
	if n := run(t, now, prev)["routing.peer_lost"]; n != 0 {
		t.Fatal(n)
	}
}

func TestAllowedVLANsEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		missing, partial bool
		want             int
	}{
		{name: "unobserved VLANs", missing: true},
		{name: "incomplete interface evidence", partial: true},
		{name: "explicitly empty VLANs", want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := dev(time.Unix(0, 0))
			d.Observe(swtele.DimConfig, evidence.StatusComplete)
			if tc.partial {
				d.Observe(swtele.DimInterfaces, evidence.StatusPartial)
			}
			i := d.Interfaces.Ensure("GE1/0/1")
			i.Kind = swtele.KindPhysical
			i.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk}
			if !tc.missing {
				i.Switching.Allowed = &set.Set[int]{}
			}
			vlans := set.New(set.Range[int]{Min: 10, Max: 20})
			d.Collect(swtele.DimConfig, d.Observed)
			d.Config = &swtele.DeviceConfig{At: d.Observed, Source: ledger.ConfigSourceSnapshot, TimeBasis: "observed", Ports: map[string]*swtele.PortConfig{i.Name: {Mode: swtele.ModeTrunk, Allowed: &vlans}}}
			if got := run(t, d, nil)["config.allowed_vlans"]; got != tc.want {
				t.Fatalf("allowed VLAN drift findings = %d, want %d", got, tc.want)
			}
		})
	}
}
