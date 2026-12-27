package query

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

// RouteRow reports one routing choice on a device. A recursive choice preserves
// the original prefix and next hop as well as the lookups needed to find its egress.
type RouteRow struct {
	Gateways       []EndpointGateway         `json:"gateways,omitempty"`
	Publisher      *RoutePublisher           `json:"publisher,omitempty"`
	PointLookups   []swtele.RouteObservation `json:"point_lookups,omitempty"`
	Destination    netip.Addr                `json:"destination"`
	Device         string                    `json:"device"`
	Mgmt           netip.Addr                `json:"mgmt"`
	VRF            string                    `json:"vrf,omitempty"`
	Coverage       evidence.Status           `json:"coverage"`
	Status         string                    `json:"status"`
	Reason         string                    `json:"reason,omitempty"`
	Prefix         netip.Prefix              `json:"prefix,omitzero"`
	Protocol       swtele.Protocol           `json:"protocol,omitempty"`
	Source         string                    `json:"source,omitempty"`
	Selection      string                    `json:"selection,omitempty"`
	ObservedAt     time.Time                 `json:"observed_at,omitzero"`
	NextHop        swtele.NextHop            `json:"next_hop,omitzero"`
	Resolution     []RouteLookup             `json:"resolution,omitempty"`
	LogicalPort    string                    `json:"logical_port,omitempty"`
	PhysicalPorts  []RoutePort               `json:"physical_ports,omitempty"`
	Egress         *RouteEgress              `json:"egress,omitempty"`
	SubnetBoundary *RouteSubnetBoundary      `json:"subnet_boundary,omitempty"`
}

// RouteSubnetBoundary records the interface observation that identifies an IPv4
// subnet's network or directed-broadcast address on a directly connected route.
type RouteSubnetBoundary struct {
	Kind             string       `json:"kind"`
	InterfaceAddress netip.Prefix `json:"interface_address"`
	ObservedAt       time.Time    `json:"observed_at"`
}

// RouteLookup is one additional lookup on the same device.
type RouteLookup struct {
	VRF        string          `json:"vrf"`
	Address    netip.Addr      `json:"address"`
	Prefix     netip.Prefix    `json:"prefix"`
	Protocol   swtele.Protocol `json:"protocol,omitempty"`
	Source     string          `json:"source"`
	Selection  string          `json:"selection,omitempty"`
	NextHop    swtele.NextHop  `json:"next_hop"`
	ObservedAt time.Time       `json:"observed_at"`
}

// RoutePort is a physical egress candidate with its reciprocal neighbor when known.
type RoutePort struct {
	Name         string     `json:"name"`
	Neighbor     string     `json:"neighbor,omitempty"`
	NeighborMgmt netip.Addr `json:"neighbor_mgmt,omitzero"`
	NeighborPort string     `json:"neighbor_port,omitempty"`
}

// Routes looks up an address independently on each device in every requested
// address-family table. An empty VRF requests all observed VRFs. "default"
// requests just the default VRF. Skew bounds correlation between observations.
func (c Context) Routes(devs []*swtele.Device, ip netip.Addr, vrf string, skew time.Duration) []RouteRow {
	var rows []RouteRow
	ip = ip.Unmap()
	family := swtele.RouteFamily(ip)
	identities := make(map[netip.Addr][]RouteOwner)
	for _, owner := range c.routeAddressOwners(ip, vrf, observationWindow{}, skew) {
		identities[owner.Mgmt] = append(identities[owner.Mgmt], owner)
	}
	for _, d := range devs {
		d = c.Ledger.ViewOf(d)
		r := routeQuery{ctx: c, device: d, skew: skew, family: family}
		for _, scope := range hostRouteTables(d, family, vrf, ip) {
			r.rows = nil
			match := lookupHostRoute(d, scope, ip, observationWindow{}, skew)
			row := r.row(ip, scope.vrf)
			for _, owner := range identities[d.Identity.Mgmt] {
				if owner.VRF == scope.vrf {
					row.Gateways = append(row.Gateways, c.endpointGateways(owner, skew)...)
				}
			}
			r.follow(scope.vrf, ip, row, nil, match)
			rows = append(rows, r.rows...)
		}
	}
	return rows
}

type routeQuery struct {
	ctx    Context
	device *swtele.Device
	skew   time.Duration
	family string
	rows   []RouteRow
}

type routeKey struct {
	vrf string
	ip  netip.Addr
}

func (r *routeQuery) finish(row RouteRow, status, reason string) {
	row.Status, row.Reason = status, reason
	r.rows = append(r.rows, row)
}

// Keep the same per-table branching and recursion bounds as path tracing.
const maxRouteBranches = 64

type scopedRouteTable struct {
	vrf   string
	table *swtele.ForwardingTable
}

// Enumerate the device's observed tables once. A missing requested table
// still has an outcome that is distinct from a complete table with no match.
func routeTables(d *swtele.Device, family, vrf string) []scopedRouteTable {
	if vrf != "" {
		return []scopedRouteTable{{vrf, d.L3.Table(vrf, family)}}
	}
	var scopes []scopedRouteTable
	for i := range d.L3.Forwarding {
		t := &d.L3.Forwarding[i]
		if t.Family == family {
			scopes = append(scopes, scopedRouteTable{cmp.Or(t.VRF, "default"), t})
		}
	}
	if len(scopes) == 0 {
		return []scopedRouteTable{{}}
	}
	slices.SortFunc(scopes, func(a, b scopedRouteTable) int { return cmp.Compare(a.vrf, b.vrf) })
	return scopes
}

type routeMatch struct {
	coverage   evidence.Status
	observedAt time.Time
	window     observationWindow
	entries    []swtele.ForwardingEntry
	source     string
	status     string
	reason     string
}

// lookupRoute is shared by the initial decision, candidate ranking and each
// recursive lookup. Port, address and neighbor evidence is joined in follow.
func lookupRoute(d *swtele.Device, tab *swtele.ForwardingTable, ip netip.Addr, win observationWindow, skew time.Duration) routeMatch {
	var m routeMatch
	if tab == nil {
		m.coverage = d.Coverage.Status(swtele.DimForwarding)
		if m.coverage.Usable() {
			m.coverage = evidence.StatusNotRequested
		}
		m.status, m.reason = "unavailable", "缺少所查地址族和路由域的运行路由表"
		return m
	}
	m.coverage, m.observedAt = tab.Coverage, tab.ObservedAt
	if !tab.Coverage.Complete() {
		m.status, m.reason = "unavailable", "路由表覆盖不完整，无法确认最长匹配"
		return m
	}
	var ok bool
	if m.window, ok = win.add(skew, tab.ObservedAt); !ok {
		m.status, m.reason = "unavailable", "路由表采样时间未知或超出关联窗口"
		return m
	}
	m.entries, m.source = tab.LongestMatch(ip)
	if len(m.entries) == 0 {
		m.status, m.reason = "no_match", "完整路由表中没有匹配的可用路由"
	}
	return m
}

func (r *routeQuery) row(ip netip.Addr, vrf string) RouteRow {
	return RouteRow{PointLookups: r.device.L3.LookupObservations(ip, vrf), Destination: ip, Device: r.device.Name(), Mgmt: r.device.Identity.Mgmt, VRF: vrf}
}

func (r *routeQuery) resolve(vrf string, ip netip.Addr, row RouteRow, visited []routeKey, win observationWindow) {
	if slices.Contains(visited, routeKey{vrf, ip}) || len(visited) >= 64 {
		r.finish(row, "unresolved", "递归下一跳形成环路或超过 64 次查询")
		return
	}
	match := lookupRoute(r.device, r.device.L3.Table(vrf, r.family), ip, win, r.skew)
	r.follow(vrf, ip, row, visited, match)
}

func (r *routeQuery) follow(vrf string, ip netip.Addr, row RouteRow, visited []routeKey, m routeMatch) {
	nested := len(visited) > 0
	if !nested {
		row.Coverage, row.ObservedAt, row.Source = m.coverage, m.observedAt, m.source
	}
	if m.status != "" {
		r.finish(row, lookupStatus(nested, m.status), m.reason)
		return
	}
	visited = append(visited, routeKey{vrf, ip})
	selection := swtele.RouteSelection(m.entries)
	for _, e := range m.entries {
		for _, n := range e.NextHops {
			if len(r.rows) >= maxRouteBranches {
				if len(r.rows) == maxRouteBranches {
					r.finish(row, "unresolved", "可选分支超过 64 条，后续分支省略")
				}
				return
			}
			branch := row
			if nested {
				step := RouteLookup{VRF: vrf, Address: ip, Prefix: e.Prefix, Protocol: e.Protocol, Source: m.source,
					Selection: selection, NextHop: n, ObservedAt: m.observedAt}
				branch.Resolution = append(slices.Clone(row.Resolution), step)
			} else {
				branch.Prefix, branch.Protocol, branch.Source, branch.NextHop = e.Prefix, e.Protocol, m.source, n
				branch.Selection = selection
				if selection == "" {
					branch.Publisher = r.publisher(vrf, e.Protocol, n, m.window)
				}
			}
			r.advance(cmp.Or(n.VRF, vrf), ip, n, branch, visited, m.window)
		}
	}
}

func lookupStatus(nested bool, status string) string {
	if nested {
		return "unresolved"
	}
	return status
}

func (r *routeQuery) advance(vrf string, ip netip.Addr, n swtele.NextHop, row RouteRow, visited []routeKey, win observationWindow) {
	switch n.Action {
	case "lookup":
		r.resolve(vrf, ip, row, visited, win)
	case "recursive":
		r.resolve(vrf, n.Address, row, visited, win)
	case "broadcast":
		row.LogicalPort = n.Interface
		r.finish(row, "matched", "广播路由")
	case "local":
		row.LogicalPort = n.Interface
		if ip != row.Destination {
			r.finish(row, "unresolved", "递归下一跳指向本机，缺少转发出口")
			return
		}
		if n.Interface != "" {
			row.Egress = r.egressEvidence(vrf, n.Interface, netip.Addr{}, win, nil)
		}
		r.finish(row, "matched", "本机接收")
	case "discard":
		r.finish(row, "matched", "丢弃路由")
	case "encap":
		r.finish(row, "unresolved", "覆盖网络封装下一跳，缺少隧道转发证据")
	case "via", "connected":
		if n.Address.IsValid() {
			ip = n.Address
		}
		row.LogicalPort = n.Interface
		if n.Action == "connected" && len(row.Resolution) == 0 && !n.Address.IsValid() {
			if boundary := r.subnetBoundary(vrf, row, win); boundary != nil {
				row.SubnetBoundary = boundary
				row.Egress = r.egressEvidence(vrf, n.Interface, netip.Addr{}, win, nil)
				r.finish(row, "matched", "")
				return
			}
		}
		ports, reason := r.egress(vrf, ip, n.Interface, win)
		row.PhysicalPorts = ports
		row.Egress = r.egressEvidence(vrf, n.Interface, ip, win, ports)
		status := "matched"
		if len(ports) == 0 {
			status = "unresolved"
		}
		r.finish(row, status, reason)
	default:
		r.finish(row, "unresolved", "无法解释下一跳动作")
	}
}
