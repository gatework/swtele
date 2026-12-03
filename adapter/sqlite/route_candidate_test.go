package sqlite_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/snapshot"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/topology"
)

// Verify the normalized import, archival writer and prefix index use the same
// candidate set as the authoritative model, for both addresses and networks.
func TestArchiveAndFullRIBChooseTheSameCandidatePaths(t *testing.T) {
	t.Parallel()
	rib, fib := testRouteDevice("192.0.2.1"), testRouteDevice("192.0.2.2")
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	candidate := func(p netip.Prefix, proto swtele.Protocol, next string, pref, cost uint64) swtele.ForwardingEntry {
		return swtele.ForwardingEntry{Prefix: p, Candidate: true, Protocol: proto, NextHops: []swtele.NextHop{{
			Action: "via", Interface: "Ethernet1", Address: netip.MustParseAddr(next), Preference: swtele.Some(pref), Metric: swtele.Some(cost),
		}}}
	}
	const root = "198.51.100."
	ecmp1 := candidate(prefix, swtele.ProtoOSPF, root+"1", 110, 20)
	ecmp2 := candidate(prefix, swtele.ProtoOSPF, root+"2", 110, 20)
	costlier := candidate(prefix, swtele.ProtoOSPF, root+"3", 110, 30)
	standby := candidate(prefix, swtele.ProtoBGP, root+"4", 200, 5)
	standby.NextHops[0].Action, standby.NextHops[0].Interface = "recursive", ""
	standbyHost := savedRoute(root+"4/32", swtele.NextHop{Action: "discard"})
	child := netip.MustParsePrefix("203.0.113.128/25")
	frozen := candidate(child, swtele.ProtoStatic, root+"5", 190, 7)
	frozen.Candidate, frozen.Selected = false, swtele.Some(true)
	lower := candidate(child, swtele.ProtoStatic, root+"6", 10, 1)
	installed := savedRoute("0.0.0.0/0", swtele.NextHop{Action: "discard"})
	installed.Selected, installed.Installed = swtele.Opt[bool]{}, swtele.Some(true)
	tables := map[netip.Addr][]swtele.ForwardingTable{
		rib.Identity.Mgmt: {savedTable(rib, "blue", lower, frozen, standby, costlier, ecmp1, ecmp2, standbyHost)},
		fib.Identity.Mgmt: {savedTable(fib, "blue", ecmp1, installed)},
	}
	data, err := json.Marshal(tables)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "forwarding.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	imported, err := snapshot.ReadForwarding(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	rib.L3.Forwarding, fib.L3.Forwarding = imported[rib.Identity.Mgmt], imported[fib.Identity.Mgmt]
	a := publishRoutes(t, rib, fib)
	// The discarded BGP alternative is the only path to this intermediate
	// prefix. A query must not depend on, or read, its corrupted payload.
	if _, err := a.db.ExecContext(t.Context(), "UPDATE hist_route_entry SET digest='broken' WHERE network='c6336404' AND bits=32"); err != nil {
		t.Fatal(err)
	}
	var candidates int
	if err := a.db.QueryRowContext(t.Context(), "SELECT count(*) FROM hist_route_entry WHERE json_extract(CAST(payload AS TEXT),'$.candidate')=1").Scan(&candidates); err != nil || candidates != 5 {
		t.Fatalf("stored raw RIB alternatives=%d, want 5: %v", candidates, err)
	}
	for _, p := range []netip.Prefix{netip.MustParsePrefix("203.0.113.42/32"), netip.MustParsePrefix("203.0.113.150/32"), prefix} {
		index, _, used, err := sqlite.LoadRouteBatch(t.Context(), a.root, a.point, p, "blue", nil)
		if err != nil || !used {
			t.Fatalf("route index not used: %v", err)
		}
		c := query.Context{Ledger: index, Graph: topology.Build(index)}
		have := c.RoutePrefixes(index.Devices(), p, "blue", time.Minute)
		all := a.q.RoutePrefixes(a.q.Ledger.Devices(), p, "blue", time.Minute)
		if !reflect.DeepEqual(have, all) {
			t.Fatalf("network %s indexed=%+v full=%+v", p, have, all)
		}
		got, more, _ := index.ByMgmt(rib.Identity.Mgmt).L3.Table("blue", "ipv4").MatchPrefix(p)
		if p.Addr() == netip.MustParseAddr("203.0.113.150") {
			if len(got) != 1 || got[0].NextHops[0].Address != frozen.NextHops[0].Address {
				t.Fatalf("explicitly selected child was displaced: %+v", got)
			}
		} else {
			var next []netip.Addr
			for _, entry := range got {
				for _, hop := range entry.NextHops {
					next = append(next, hop.Address)
				}
			}
			if !reflect.DeepEqual(next, []netip.Addr{ecmp1.NextHops[0].Address, ecmp2.NextHops[0].Address}) {
				t.Fatalf("lost tied paths or kept backup: %+v", next)
			}
		}
		fibRows, _, source := index.ByMgmt(fib.Identity.Mgmt).L3.Table("blue", "ipv4").MatchPrefix(p)
		if len(fibRows) != 1 || fibRows[0].Prefix.Bits() != 0 || source != "fib" {
			t.Fatalf("uninstalled candidate displaced FIB decision: %+v, %s", fibRows, source)
		}
		if p == prefix && (len(more) != 1 || !more[0].Selected.Or(false)) {
			t.Fatalf("incorrect selected child: %+v", more)
		}
		if !p.IsSingleIP() {
			continue
		}
		if full, projected := a.q.Routes(a.q.Ledger.Devices(), p.Addr(), "blue", time.Minute), c.Routes(index.Devices(), p.Addr(), "blue", time.Minute); !reflect.DeepEqual(full, projected) {
			t.Fatalf("host %s indexed=%+v full=%+v", p, projected, full)
		}
	}
}
