package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set/ipset"
	"github.com/gatework/swtele"
)

// Each ancestor is an equality seek on the route set, length and address.
// A subnet additionally needs one address interval on the more-specific index.
const selectRoutePrefixes = `
 SELECT e.ordinal,e.network,e.bits,e.payload,e.digest FROM json_each(?2) a
 CROSS JOIN hist_route_entry e ON e.routes=?1 AND e.bits=CAST(a.key AS INTEGER) AND e.network=a.value
 UNION ALL
 SELECT e.ordinal,e.network,e.bits,e.payload,e.digest FROM hist_route_entry e INDEXED BY hist_route_subnet
 WHERE ?3 AND e.routes=?1 AND e.network BETWEEN ?4 AND ?5 AND e.bits>?6`

type routeProbe struct {
	scope  deviceRouteScope
	target netip.Prefix
}

type routeSetProbe struct {
	set    string
	target netip.Prefix
}

type indexedEntry struct {
	ordinal int
	entry   swtele.ForwardingEntry
}

type routeProbes struct {
	tables  map[deviceRouteScope]*routeTableProjection
	byHost  map[string][]deviceRouteScope
	seen    map[routeProbe]bool
	pending []routeProbe
}

func (p *routeProbes) add(scope deviceRouteScope, target netip.Prefix) {
	probe := routeProbe{scope, target}
	t := p.tables[scope]
	if t == nil || !t.table.Coverage.Complete() || t.table.ObservedAt.IsZero() || p.seen[probe] || !target.IsValid() || swtele.RouteFamily(target.Addr()) != t.table.Family {
		return
	}
	p.seen[probe] = true
	p.pending = append(p.pending, probe)
}

func (r *routeReplay) fetchPrefixes(ctx context.Context, tx *sql.Tx, tables map[deviceRouteScope]*routeTableProjection) error {
	p := routeProbes{tables: tables, byHost: make(map[string][]deviceRouteScope), seen: make(map[routeProbe]bool)}
	for scope := range tables {
		p.byHost[scope.host] = append(p.byHost[scope.host], scope)
		// An exact interface owner may point at a gateway whose local VRF
		// name differs. Its independent LPM still targets the original IP.
		if r.target.IsSingleIP() || r.vrf == "" || r.vrf == scope.vrf {
			p.add(scope, r.target)
		}
	}
	r.observations(func(scope deviceRouteScope, n swtele.NextHop, ip netip.Addr) {
		r.followProbe(&p, scope, n, netip.PrefixFrom(ip, ip.BitLen()))
	})
	stmt, err := tx.PrepareContext(ctx, selectRoutePrefixes)
	if err != nil {
		return storageError("prepare route prefix search", err)
	}
	defer stmt.Close()
	cached := make(map[routeSetProbe][]indexedEntry)
	for len(p.pending) > 0 {
		if err := ctx.Err(); err != nil {
			return storageError("load route prefix dependencies", err)
		}
		probe := p.pending[0]
		p.pending = p.pending[1:]
		t := tables[probe.scope]
		key := routeSetProbe{t.set, probe.target}
		entries, ok := cached[key]
		if !ok {
			entries, err = readRoutePrefixes(ctx, stmt, key)
			if err != nil {
				return err
			}
			cached[key] = entries
		}
		if err := r.includeEntries(&p, probe, t, entries); err != nil {
			return err
		}
	}
	return nil
}

func (r *routeReplay) includeEntries(p *routeProbes, probe routeProbe, t *routeTableProjection, entries []indexedEntry) error {
	// Read and verify every matching alternative, but resolve only paths
	// chosen by the same election as the full device model.
	matched := *t.table
	matched.Entries = nil
	best := -1
	for _, x := range entries {
		e := x.entry
		if !e.Eligible(t.table.IndexedSource) {
			return errors.New("sqlite: ineligible indexed route")
		}
		t.entries[x.ordinal] = e
		bits := e.Prefix.Bits()
		if bits == 0 && probe.target == r.target && !e.PendingSelection() {
			r.gatewayProbes(p, probe.scope, e)
		}
		if bits < best || bits > probe.target.Bits() {
			continue
		}
		if bits > best {
			best, matched.Entries = bits, matched.Entries[:0]
		}
		matched.Entries = append(matched.Entries, e)
	}
	winners, _, _ := matched.MatchPrefix(probe.target)
	for _, e := range winners {
		for _, hop := range e.NextHops {
			r.followProbe(p, probe.scope, hop, probe.target)
		}
	}
	return nil
}

func (r *routeReplay) followProbe(p *routeProbes, scope deviceRouteScope, n swtele.NextHop, target netip.Prefix) {
	if n.AdvertisingRouter.Is4() {
		r.publisherAddresses(scope.host, n.AdvertisingRouter)
	}
	scope.vrf = cmp.Or(n.VRF, scope.vrf)
	if n.Address.IsValid() {
		r.arp[n.Address.Unmap()] = true
	}
	switch n.Action {
	case "recursive":
		p.add(scope, netip.PrefixFrom(n.Address, n.Address.BitLen()))
	case "lookup":
		// Only a host lookup transfers a concrete destination into another VRF.
		if target.IsSingleIP() {
			p.add(scope, target)
		}
	case "connected":
		if target.IsSingleIP() {
			r.arp[target.Addr()] = true
		}
	}
}

// OSPF identifies the advertising router by router ID. Physical port evidence
// for that neighbor is keyed by its session address, which may differ from
// both its router ID and the forwarding next hop.
func (r *routeReplay) publisherAddresses(host string, rid netip.Addr) {
	for _, peer := range r.byHost[host].L3.Peers {
		if peer.Proto == swtele.ProtoOSPF && peer.RouterID == rid.String() && peer.Address.IsValid() {
			r.arp[peer.Address.Unmap()] = true
		}
	}
}

// Unscoped ARP ownership and default gateways require the real next-hop LPM
// in *every* VRF on the reporting device, even when the user filtered the VRF.
func (r *routeReplay) gatewayProbes(p *routeProbes, scope deviceRouteScope, e swtele.ForwardingEntry) {
	for _, n := range e.NextHops {
		ip := n.Address.Unmap()
		if !ip.IsValid() || (n.Action != "via" && n.Action != "recursive") {
			continue
		}
		r.arp[ip] = true
		for _, s := range p.byHost[scope.host] {
			p.add(s, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
}

func readRoutePrefixes(ctx context.Context, stmt *sql.Stmt, probe routeSetProbe) ([]indexedEntry, error) {
	p := probe.target
	block, err := ipset.RangeOfPrefix(p)
	if err != nil {
		return nil, storageError("calculate route prefix bounds", err)
	}
	ancestors := make([]string, p.Bits()+1)
	for bits := range ancestors {
		ancestors[bits] = hex.EncodeToString(netip.PrefixFrom(p.Addr(), bits).Masked().Addr().AsSlice())
	}
	body, err := json.Marshal(ancestors)
	if err != nil {
		return nil, storageError("encode route ancestors", err)
	}
	last := hex.EncodeToString(block.To().AsSlice())
	rows, err := stmt.QueryContext(ctx, probe.set, string(body), !p.IsSingleIP(), ancestors[p.Bits()], last, p.Bits())
	if err != nil {
		return nil, storageError("select route prefixes", err)
	}
	defer rows.Close()
	var entries []indexedEntry
	for rows.Next() {
		var x indexedEntry
		var network, digest string
		var bits int
		var payload []byte
		if err := rows.Scan(&x.ordinal, &network, &bits, &payload, &digest); err != nil {
			return nil, storageError("read indexed route", err)
		}
		if string(evidence.DigestOf(payload)) != digest {
			return nil, errors.New("sqlite: indexed route payload digest mismatch")
		}
		if err := json.Unmarshal(payload, &x.entry); err != nil {
			return nil, storageError("decode indexed route", err)
		}
		prefix := x.entry.Prefix.Masked()
		if !prefix.IsValid() || prefix.Bits() != bits || hex.EncodeToString(prefix.Addr().AsSlice()) != network || !p.Overlaps(prefix) {
			return nil, errors.New("sqlite: route prefix index disagrees with payload")
		}
		entries = append(entries, x)
	}
	return entries, storageError("read route prefixes", rows.Err())
}
