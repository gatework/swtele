package query_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/topology"
)

func TestPeerTablesPreservesIncompleteReceipt(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := swtele.New(device.Device{Name: "leaf"}, at)
	d.Observe(swtele.DimBGP, evidence.StatusPartial)
	d.Collect(swtele.DimBGP, at)
	tables := query.PeerTables([]*swtele.Device{d}, []evidence.Dimension{swtele.DimBGP}, "default")
	if len(tables) != 1 || tables[0].Coverage != evidence.StatusPartial || !tables[0].ObservedAt.Equal(at) {
		t.Fatalf("incomplete peer table: %+v", tables)
	}
}

func TestProtocolSessionNeedsMatchingPhysicalEvidence(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := swtele.New(device.Device{Name: "a", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	b := swtele.New(device.Device{Name: "b", Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	ip := netip.MustParseAddr("198.51.100.2")
	a.Neighbors = []swtele.Neighbor{{System: "b", Protocol: "lldp", LocalPort: "Eth1/1", Port: "Eth1/2"}}
	b.Neighbors = []swtele.Neighbor{{System: "a", Protocol: "cdp", LocalPort: "Eth1/2", Port: "Eth1/1"}}
	a.Aggregates = []swtele.Aggregate{{Name: "Po1", Members: []swtele.AggMember{{Port: "Eth1/1", Selected: true}}}}
	a.Interfaces.Ensure("Po1").VRF = "blue"
	b.Aggregates = []swtele.Aggregate{{Name: "Po2", Members: []swtele.AggMember{{Port: "Eth1/2", Selected: true}}}}
	b.Interfaces.Ensure("Eth1/2").Aggregate = "Po2"
	b.Interfaces.Ensure("Po2").Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(ip, 30)}}
	for _, d := range []*swtele.Device{a, b} {
		for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimAddresses, swtele.DimAggregates} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
	}
	a.Observe(swtele.DimOSPF, evidence.StatusPartial)
	a.Collect(swtele.DimOSPF, at)
	a.L3.Peers = []swtele.Peer{
		{Proto: swtele.ProtoOSPF, Interface: "Po1", Address: ip},
		{Proto: swtele.ProtoOSPF, Interface: "Po1", Address: b.Identity.Mgmt},
		{Proto: swtele.ProtoOSPF, Interface: "Po1", VRF: "red", Address: ip},
		{Proto: swtele.ProtoBGP, Address: ip},
	}
	l := ledger.New("t", at, []*swtele.Device{a, b})
	q := query.Context{Ledger: l, Graph: topology.Build(l)}
	rows := q.RoutingPeers(l.Devices(), "", "", time.Minute)
	if len(rows) != 4 || len(rows[0].Links) != 1 || rows[0].Links[0].Port != "Eth1/2" ||
		rows[0].Coverage != evidence.StatusPartial || rows[0].ObservedAt != at {
		t.Fatalf("session and link: %+v", rows)
	}
	for _, r := range rows[1:] {
		if len(r.Links) != 0 {
			t.Errorf("unsupported link: %+v", r)
		}
	}
	if got := q.RoutingPeers(l.Devices(), swtele.ProtoOSPF, "blue", time.Minute); len(got) != 2 {
		t.Errorf("VRF selection: %+v", got)
	}
	b.Collected[swtele.DimNeighbors] = at.Add(time.Hour)
	if got := q.RoutingPeers(l.Devices(), swtele.ProtoOSPF, "blue", time.Minute); len(got[0].Links) != 0 {
		t.Errorf("stale link: %+v", got)
	}
	b.Collect(swtele.DimNeighbors, at)
	b.Neighbors = nil
	q.Graph = topology.Build(l)
	if got := q.RoutingPeers(l.Devices(), swtele.ProtoOSPF, "blue", time.Minute); len(got[0].Links) != 0 {
		t.Errorf("one-way link: %+v", got)
	}
}
