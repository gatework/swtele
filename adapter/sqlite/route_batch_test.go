package sqlite_test

import (
	"database/sql"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/topology"
)

type archivedRoutes struct {
	root  string
	db    *sql.DB
	point sqlite.BatchPoint
	q     query.Context
}

func publishRoutes(t *testing.T, devs ...*swtele.Device) archivedRoutes {
	t.Helper()
	r := archivedRoutes{root: t.TempDir(), point: sqlite.BatchPoint{ID: "route-a", At: devs[0].Observed, Detail: true}}
	var err error
	r.db, err = sqlite.OpenWriter(t.Context(), r.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.db.Close() })
	h, err := sqlite.NewHistory(t.Context(), r.db)
	if err != nil {
		t.Fatal(err)
	}
	m := ledger.Manifest{Batch: r.point.ID, At: r.point.At, Schema: swtele.Schema, Index: map[string]ledger.DeviceIndex{}, ForwardingDigests: map[string]evidence.Digest{}}
	for _, d := range devs {
		host := d.Identity.Mgmt.String()
		m.Devices = append(m.Devices, host)
		m.Index[host] = ledger.IndexDevice(d)
		m.ForwardingDigests[host], err = ledger.ForwardingDigest(d)
		if err != nil {
			t.Fatal(err)
		}
	}
	m.Totals = m.Count()
	l := ledger.New(m.Batch, m.At, devs)
	r.q = query.Context{Ledger: l, Graph: topology.Build(l)}
	if err := h.Put(t.Context(), workflow.ArchiveBatch{View: &workflow.View{Ledger: l, Manifest: m, Graph: r.q.Graph}}); err != nil {
		t.Fatal(err)
	}
	return r
}

func testRouteDevice(host string) *swtele.Device {
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr(host)}, time.Unix(1700001000, 0).UTC())
	for _, dim := range []evidence.Dimension{swtele.DimForwarding, swtele.DimAddresses, swtele.DimInterfaces, swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors, swtele.DimOSPF} {
		d.Collect(dim, d.Observed)
		d.Observe(dim, evidence.StatusComplete)
	}
	return d
}

func savedTable(d *swtele.Device, vrf string, es ...swtele.ForwardingEntry) swtele.ForwardingTable {
	return swtele.ForwardingTable{VRF: vrf, Family: "ipv4", Coverage: evidence.StatusComplete, ObservedAt: d.Observed, Entries: es}
}
func savedRoute(p string, h ...swtele.NextHop) swtele.ForwardingEntry {
	return swtele.ForwardingEntry{Prefix: netip.MustParsePrefix(p), Selected: swtele.Some(true), NextHops: h}
}

func TestRouteIndexQueriesPreserveIntermediateLookupsAndECMP(t *testing.T) {
	t.Parallel()
	one, two := testRouteDevice("192.0.2.1"), testRouteDevice("192.0.2.2")
	one.Identity.Name, two.Identity.Name = "one", "two"
	via := swtele.NextHop{Action: "via", Interface: "Ethernet1/1", Address: netip.MustParseAddr("198.51.100.2")}
	viaB := via
	viaB.Interface = "Ethernet1/2"
	viaB.Address = netip.MustParseAddr("198.51.100.3")
	recursive := swtele.NextHop{Action: "recursive", VRF: "uplink", Address: netip.MustParseAddr("198.51.100.6")}
	drop := swtele.NextHop{Action: "discard", Reported: swtele.ReportedRouteFields{Protocol: "Static", NextHop: "0.0.0.0", Interface: "NULL0"}}
	one.L3.Forwarding = []swtele.ForwardingTable{
		savedTable(one, "blue", savedRoute("203.0.113.0/25", via), savedRoute("0.0.0.0/0", drop), savedRoute("203.0.113.0/24", recursive), savedRoute("203.0.113.128/25", drop), savedRoute("192.0.2.128/25", drop)),
		savedTable(one, "uplink", savedRoute("198.51.100.4/30", via, viaB)),
	}
	for _, p := range []string{via.Interface, viaB.Interface} {
		i := one.Interfaces.Ensure(p)
		i.Kind = swtele.KindPhysical
		i.VRF = "uplink"
	}
	dest := netip.MustParseAddr("203.0.113.200")
	one.L3.Lookups = []swtele.RouteObservation{{Destination: dest, VRF: "blue", Coverage: evidence.StatusComplete, Source: "rib", ObservedAt: one.Observed, Entry: savedRoute("203.0.113.128/25", drop)}, {Destination: netip.MustParseAddr("192.0.2.77"), VRF: "blue", Coverage: evidence.StatusComplete, ObservedAt: one.Observed}}
	core := two.Interfaces.Ensure("Ethernet1/1")
	core.Kind = swtele.KindPhysical
	core.VRF = "uplink"
	core.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(via.Address, 30)}}
	one.L3.Peers = []swtele.Peer{{Proto: swtele.ProtoOSPF, VRF: "uplink", Interface: via.Interface, Address: via.Address, Established: true, State: "Full"}}
	uninstalled := savedRoute("0.0.0.0/0", drop)
	uninstalled.Installed = swtele.Some(false)
	two.L3.Forwarding = []swtele.ForwardingTable{savedTable(two, "blue", uninstalled)}
	archive := publishRoutes(t, one, two)
	// A corrupt unrelated route must never be fetched by either lookup.
	if _, err := archive.db.ExecContext(t.Context(), "UPDATE hist_route_entry SET payload=x'00' WHERE network='c0000280' AND bits=25"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []netip.Prefix{netip.PrefixFrom(dest, 32), netip.MustParsePrefix("203.0.113.0/24")} {
		l, m, used, err := sqlite.LoadRouteBatch(t.Context(), archive.root, archive.point, p, "blue", nil)
		if err != nil || !used || l == nil || m.Batch != archive.point.ID {
			t.Fatalf("indexed %v: used=%v err=%v", p, used, err)
		}
		c := query.Context{Ledger: l, Graph: topology.Build(l)}
		got := c.RoutePrefixes(l.Devices(), p, "blue", time.Minute)
		want := archive.q.RoutePrefixes(archive.q.Ledger.Devices(), p, "blue", time.Minute)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("CIDR replay differs: got %+v, want %+v", got, want)
		}
		if got[1].Status != "no_match" || got[1].Source != "fib" {
			t.Fatalf("empty filtered FIB lost its source: %+v", got[1])
		}
		if p.IsSingleIP() {
			have := c.Routes(l.Devices(), dest, "blue", time.Minute)
			full := archive.q.Routes(archive.q.Ledger.Devices(), dest, "blue", time.Minute)
			if !reflect.DeepEqual(have, full) || len(l.ByMgmt(one.Identity.Mgmt).L3.Lookups) != 1 {
				t.Fatalf("point lookup differs: %+v vs %+v", have, full)
			}
		} else if len(got[0].Covering.Choices) != 2 || len(got[0].Covering.Choices[0].Egress.Peers) != 1 || len(got[0].Covering.Choices[0].Egress.Owners) != 1 || got[0].MoreSpecificCoverage != "full" {
			t.Fatalf("lost children, recursion or peer: %+v", got[0])
		}
	}
	missing := netip.MustParsePrefix("192.0.2.128/25")
	if _, _, _, err := sqlite.LoadRouteBatch(t.Context(), archive.root, archive.point, missing, "blue", nil); err == nil {
		t.Fatal("corrupt selected prefix accepted")
	}
}

func TestRouteIndexMissingOrExpiredCannotProduceAnEmptyDecision(t *testing.T) {
	t.Parallel()
	d := testRouteDevice("192.0.2.1")
	a := publishRoutes(t, d)
	p := netip.MustParsePrefix("203.0.113.8/32")
	if _, _, used, err := sqlite.LoadRouteBatch(t.Context(), t.TempDir(), a.point, p, "", nil); used || err != nil {
		t.Fatal(used, err)
	}
	if _, err := a.db.ExecContext(t.Context(), "DELETE FROM hist_route_model"); err != nil {
		t.Fatal(err)
	}
	if _, _, used, err := sqlite.LoadRouteBatch(t.Context(), a.root, a.point, p, "", nil); used || err != nil {
		t.Fatal(used, err)
	}
	if _, err := a.db.ExecContext(t.Context(), "UPDATE hist_batch SET detail=0,manifest=NULL,receipts=NULL"); err != nil {
		t.Fatal(err)
	}
	if _, _, used, err := sqlite.LoadRouteBatch(t.Context(), a.root, a.point, p, "", nil); used || err == nil {
		t.Fatal(used, err)
	}
}

func TestRouteIndexRestoresOSPFPublisherSessionAddresses(t *testing.T) {
	t.Parallel()
	d := testRouteDevice("192.0.2.1")
	entries := make([]swtele.ForwardingEntry, 2)
	for i := range entries {
		rid := netip.AddrFrom4([4]byte{192, 0, 2, byte(20 + i)})
		source := netip.AddrFrom4([4]byte{198, 51, 100, byte(30 + i)})
		mac := swtele.MAC{2, 0, 0, 0, 0, byte(i + 1)}
		d.L3.Peers = append(d.L3.Peers, swtele.Peer{Proto: swtele.ProtoOSPF, VRF: "blue", RouterID: rid.String(), Interface: "Vlan10", Address: source, Established: true})
		d.L3.ARP = append(d.L3.ARP, swtele.ARPEntry{IP: source, MAC: mac, VLAN: 10, VRF: "blue", Interface: "Vlan10"})
		d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: mac, VLAN: 10, Port: "Ethernet1", Kind: swtele.MACDynamic})
		entries[i] = savedRoute("203.0.113.0/24", swtele.NextHop{Action: "via", Interface: "Vlan10", Address: netip.MustParseAddr("198.51.100.99"), AdvertisingRouter: rid})
		entries[i].Protocol = swtele.ProtoOSPF
	}
	dest := netip.MustParseAddr("203.0.113.25")
	d.L3.Forwarding = []swtele.ForwardingTable{savedTable(d, "blue", entries[0])}
	d.L3.Lookups = []swtele.RouteObservation{{Destination: dest, VRF: "blue", Source: "rib", Coverage: evidence.StatusComplete, ObservedAt: d.Observed, Entry: entries[1]}}
	a := publishRoutes(t, d)
	for target, want := range map[netip.Prefix]int{entries[0].Prefix: 1, netip.PrefixFrom(dest, 32): 2} {
		l, _, used, err := sqlite.LoadRouteBatch(t.Context(), a.root, a.point, target, "blue", nil)
		if !used || err != nil {
			t.Fatal(used, err)
		}
		got := l.ByMgmt(d.Identity.Mgmt)
		if len(got.L3.ARP) != want || len(got.L2.MACs) != want {
			t.Fatalf("%v: publisher sessions lost: ARP %v MAC %v", target, got.L3.ARP, got.L2.MACs)
		}
	}
}

func TestRouteIndexRejectsChangedNextHopAtSamePrefix(t *testing.T) {
	t.Parallel()
	d := testRouteDevice("192.0.2.1")
	entry := savedRoute("203.0.113.0/24", swtele.NextHop{Action: "discard"})
	d.L3.Forwarding = []swtele.ForwardingTable{savedTable(d, "blue", entry)}
	a := publishRoutes(t, d)
	if _, err := a.db.ExecContext(t.Context(), `UPDATE hist_route_entry SET payload=json_set(payload,'$.next_hops[0].action','local')`); err != nil {
		t.Fatal(err)
	}
	if _, _, used, err := sqlite.LoadRouteBatch(t.Context(), a.root, a.point, entry.Prefix, "blue", nil); used || err == nil {
		t.Fatal("tampered next hop accepted", used, err)
	}
}

func TestRouteIndexReplaysHostOwnersGatewayAcrossVRFs(t *testing.T) {
	t.Parallel()
	owner, gw := testRouteDevice("192.0.2.1"), testRouteDevice("192.0.2.2")
	dest := netip.MustParseAddr("203.0.113.101")
	next := netip.MustParseAddr("203.0.113.1")
	p := owner.Interfaces.Ensure("mgmt0")
	p.Kind, p.VRF, p.Addresses = swtele.KindMgmt, "management", []swtele.IfAddr{{Prefix: netip.PrefixFrom(dest, 24)}}
	q := gw.Interfaces.Ensure("Ethernet1/1")
	q.Kind, q.VRF, q.Addresses = swtele.KindPhysical, "default", []swtele.IfAddr{{Prefix: netip.PrefixFrom(next, 24)}}
	q.MAC = swtele.MAC{2, 0, 0, 0, 0, 2}
	owner.L3.ARP = []swtele.ARPEntry{{IP: next, MAC: q.MAC, Interface: p.Name, VRF: p.VRF}}
	owner.L3.Forwarding = []swtele.ForwardingTable{savedTable(owner, p.VRF,
		savedRoute("0.0.0.0/0", swtele.NextHop{Action: "via", Address: next, Interface: p.Name}),
		savedRoute("203.0.113.0/24", swtele.NextHop{Action: "connected", Interface: p.Name}),
		savedRoute("203.0.113.101/32", swtele.NextHop{Action: "local", Interface: p.Name}))}
	gw.L3.Forwarding = []swtele.ForwardingTable{savedTable(gw, q.VRF, savedRoute("203.0.113.0/24", swtele.NextHop{Action: "connected", Interface: q.Name}))}
	a := publishRoutes(t, owner, gw)
	l, _, used, err := sqlite.LoadRouteBatch(t.Context(), a.root, a.point, netip.PrefixFrom(dest, 32), "management", nil)
	if !used || err != nil {
		t.Fatal(used, err)
	}
	projected := query.Context{Ledger: l, Graph: topology.Build(l)}
	got := projected.MatchRoutes(l.Devices(), dest, "management", time.Minute)
	want := a.q.MatchRoutes(a.q.Ledger.Devices(), dest, "management", time.Minute)
	if !reflect.DeepEqual(got, want) || len(got.Gateways) != 1 || len(got.Gateways[0].Routes) != 1 || got.Gateways[0].Routes[0].VRF != "default" || got.Gateways[0].Routes[0].LogicalPort != q.Name {
		t.Fatalf("missing host interface subnet, gateway ARP, or return route: got %+v, want %+v", got.Gateways, want.Gateways)
	}
	// Selecting only the reporter excludes a non-peer context device.
	l, _, used, err = sqlite.LoadRouteBatch(t.Context(), a.root, a.point, netip.PrefixFrom(dest, 32), "management", &ledger.Selection{Hosts: map[string]bool{owner.Identity.Mgmt.String(): true}})
	if !used || err != nil || len(l.Devices()) != 1 || l.ByMgmt(gw.Identity.Mgmt) != nil {
		t.Fatal("selection unexpectedly expanded", used, err)
	}
}

func TestRouteReplaySortScratchStaysInMemory(t *testing.T) {
	t.Parallel()
	a := publishRoutes(t, testRouteDevice("192.0.2.1"))
	err := sqlite.Read(t.Context(), a.root, func(db *sql.DB) error {
		var store int
		if err := db.QueryRowContext(t.Context(), "PRAGMA temp_store").Scan(&store); err != nil {
			return err
		}
		if store != 2 {
			t.Errorf("temporary sort storage mode %d cannot spill through the read-only VFS", store)
		}
		var n int
		return db.QueryRowContext(t.Context(), `WITH RECURSIVE series(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM series WHERE i<10000)
		SELECT count(*) FROM (SELECT printf('%01024d', i) AS value FROM series ORDER BY value DESC)`).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
}
