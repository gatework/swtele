package query

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
)

// DeviceLookup identifies the device which actually answered a point lookup.
type DeviceLookup struct {
	Device      string
	Mgmt        netip.Addr
	Observation swtele.RouteObservation
}

func hostRouteTables(d *swtele.Device, family, vrf string, ip netip.Addr) []scopedRouteTable {
	tables := routeTables(d, family, vrf)
	if vrf != "" {
		return tables
	}
	for _, obs := range d.L3.LookupObservations(ip, vrf) {
		scope := cmp.Or(obs.VRF, "default")
		if len(tables) == 1 && tables[0].vrf == "" && tables[0].table == nil {
			tables = nil
		}
		if !slices.ContainsFunc(tables, func(t scopedRouteTable) bool { return t.vrf == scope }) {
			tables = append(tables, scopedRouteTable{vrf: scope})
		}
	}
	return tables
}

// A point lookup answers its exact address when a whole table is absent or
// incomplete. It never enters prefix searches or fills neighboring addresses.
func lookupHostRoute(d *swtele.Device, table scopedRouteTable, ip netip.Addr, win observationWindow, skew time.Duration) routeMatch {
	m := lookupRoute(d, table.table, ip, win, skew)
	candidate := len(m.entries) != 0 && m.entries[0].PendingSelection()
	if m.status != "unavailable" && !candidate {
		return m
	}
	if candidate {
		// Prefer the device's actual answer when it can be correlated with
		// this candidate table. A stale point lookup cannot override it.
		win = m.window
	}
	observed := d.L3.LookupObservations(ip, table.vrf)
	for _, source := range []string{"rib", "cef"} {
		for _, obs := range observed {
			w, ok := win.add(skew, obs.ObservedAt)
			if obs.Source != source || !obs.Coverage.Complete() || !ok {
				continue
			}
			m.window, m.observedAt, m.source = w, obs.ObservedAt, source+"_lookup"
			if !obs.Entry.Prefix.IsValid() {
				m.entries = nil
				m.status, m.reason = "no_match", "设备对该地址的点查明确报告未命中"
				return m
			}
			m.entries = []swtele.ForwardingEntry{obs.Entry}
			m.status, m.reason = "", ""
			return m
		}
	}
	return m
}

// EndpointGateway is a default next hop actually used by the device owning
// the destination address. The gateway's independent LPM is read in its own VRF.
type EndpointGateway struct {
	Reporter RouteOwner    `json:"reporter"`
	Network  netip.Prefix  `json:"network"`
	Gateway  SubnetGateway `json:"gateway"`
	Routes   []RouteRow    `json:"routes,omitempty"`
}

func (c Context) endpointGateways(owner RouteOwner, skew time.Duration) []EndpointGateway {
	d := c.Ledger.ByMgmt(owner.Mgmt)
	t := d.L3.Table(owner.VRF, swtele.RouteFamily(owner.Address.Addr()))
	if t == nil || !t.Coverage.Complete() {
		return nil
	}
	net := owner.Address.Masked()
	if net.IsSingleIP() || net.Bits() <= 0 {
		return nil
	}
	win, ok := (observationWindow{owner.ObservedAt, owner.ObservedAt}).add(skew, t.ObservedAt)
	if !ok {
		return nil
	}
	source := t.Source()
	e := connectedSubnet(t, net, source, owner.Interface)
	r := routeQuery{ctx: c, device: d, family: t.Family, skew: skew}
	var out []EndpointGateway
	for _, g := range r.subnetGateways(t, net, &e, source, win) {
		fact := EndpointGateway{Reporter: owner, Network: net, Gateway: g}
		if len(g.Owners) == 1 {
			o := g.Owners[0]
			gw := c.Ledger.ByMgmt(o.Mgmt)
			table := gw.L3.Table(o.VRF, t.Family)
			if w, ok := win.add(skew, o.ObservedAt); ok && table != nil {
				q := routeQuery{ctx: c, device: gw, family: t.Family, skew: skew}
				ip := owner.Address.Addr()
				m := lookupHostRoute(gw, scopedRouteTable{o.VRF, table}, ip, w, skew)
				if len(m.entries) == 0 || !m.entries[0].PendingSelection() {
					q.follow(o.VRF, ip, q.row(ip, o.VRF), nil, m)
					fact.Routes = slices.DeleteFunc(q.rows, func(row RouteRow) bool {
						return slices.ContainsFunc(row.Resolution, func(step RouteLookup) bool { return step.Selection != "" })
					})
				}
			}
		}
		out = append(out, fact)
	}
	return out
}
