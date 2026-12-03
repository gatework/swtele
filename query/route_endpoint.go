package query

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// SubnetAttachment identifies a gateway-side interface carrying the subnet.
// Members may share its address. Adopted records an independently observed default next hop.
type SubnetAttachment struct {
	Address   netip.Prefix
	Interface string
	Members   []RouteOwner
	Adopted   bool
	Router    bool
}

// MatchEndpoint keeps the longest forwarding decisions and the connected subnets
// that locate the host. MatchRoutes remains the per-device/VRF forwarding view.
func (c Context) MatchEndpoint(devices []*swtele.Device, ip netip.Addr, vrf string, skew time.Duration) RouteMatches {
	m := c.MatchRoutes(devices, ip, vrf, skew)
	ip = m.Destination
	if c.Ledger == nil || !ip.IsGlobalUnicast() ||
		slices.ContainsFunc(m.Scopes, func(s RouteScopeMatch) bool { return len(s.Interfaces) != 0 }) ||
		slices.ContainsFunc(m.Rows, func(r RouteRow) bool { return r.SubnetBoundary != nil }) {
		return m
	}
	m.FleetSummary = true
	best := -1
	selected := make(map[netip.Addr]bool, len(devices))
	for _, d := range devices {
		selected[d.Identity.Mgmt] = true
	}
	byVRF := make(map[string][]ledger.Gateway)
	for _, candidate := range c.Ledger.Subnet(ip) {
		name := cmp.Or(candidate.Interface.VRF, "default")
		if selected[candidate.Device.Identity.Mgmt] && (vrf == "" || vrf == name) {
			byVRF[name] = append(byVRF[name], candidate)
		}
	}
	for i := range m.Scopes {
		s := &m.Scopes[i]
		best = max(best, s.Prefix.Bits())
		c.attachSubnet(s, byVRF[s.VRF], ip, skew)
	}
	if best < 0 {
		return m
	}
	m.Scopes = slices.DeleteFunc(m.Scopes, func(s RouteScopeMatch) bool {
		return s.Prefix.Bits() < best && len(s.Attachments) == 0 && len(s.SubnetGateways) == 0
	})
	type table struct {
		mgmt netip.Addr
		vrf  string
	}
	visible := make(map[table]bool)
	m.Rows = nil
	for _, s := range m.Scopes {
		for _, d := range s.Devices {
			visible[table{d.Mgmt, s.VRF}] = true
			m.Rows = append(m.Rows, d.Choices...)
		}
	}
	m.Lookups = slices.DeleteFunc(m.Lookups, func(l DeviceLookup) bool {
		return !visible[table{l.Mgmt, cmp.Or(l.Observation.VRF, "default")}]
	})
	return m
}

func (c Context) attachSubnet(s *RouteScopeMatch, candidates []ledger.Gateway, ip netip.Addr, skew time.Duration) {
	type gatewayKey struct {
		addr netip.Prefix
		port string
	}
	groups := make(map[gatewayKey]*SubnetAttachment)
	adopted := make(map[RouteOwner]bool)
	seenHops := make(map[netip.Addr]bool)
	longest := -1
	for _, candidate := range candidates {
		owner, defaults, ok := c.connectedInterface(candidate, ip, s.VRF, skew)
		hostPort := candidate.Interface.Kind == swtele.KindMgmt || candidate.Interface.Kind == swtele.KindLoopback
		if !ok || owner.Address.Bits() < longest || hostPort && len(defaults) == 0 {
			continue
		}
		if owner.Address.Bits() > longest {
			longest = owner.Address.Bits()
			clear(groups)
			clear(adopted)
			clear(seenHops)
		}
		for _, gw := range defaults {
			seenHops[gw.Address] = true
			for _, o := range gw.Owners {
				adopted[o] = true
			}
		}
		if hostPort {
			continue
		}
		key := gatewayKey{owner.Address, candidate.Interface.Key()}
		g := groups[key]
		if g == nil {
			g = &SubnetAttachment{Address: owner.Address, Interface: owner.Interface}
			groups[key] = g
		}
		if !slices.Contains(g.Members, owner) {
			g.Members = append(g.Members, owner)
		}
		g.Router = g.Router || c.Ledger.Router(candidate.Device)
	}
	for _, g := range groups {
		g.Adopted = slices.ContainsFunc(g.Members, func(o RouteOwner) bool { return adopted[o] })
		s.Attachments = append(s.Attachments, *g)
	}
	s.SubnetGateways = slices.SortedFunc(maps.Keys(seenHops), netip.Addr.Compare)
	slices.SortFunc(s.Attachments, func(a, b SubnetAttachment) int {
		return cmp.Or(a.Address.Compare(b.Address), cmp.Compare(a.Interface, b.Interface))
	})
	// Prefer independently identified gateway owners over other hosts on the link.
	if slices.ContainsFunc(s.Attachments, func(g SubnetAttachment) bool { return g.Adopted }) {
		s.Attachments = slices.DeleteFunc(s.Attachments, func(g SubnetAttachment) bool { return !g.Adopted })
	}
}

func (c Context) connectedInterface(candidate ledger.Gateway, ip netip.Addr, vrf string, skew time.Duration) (RouteOwner, []SubnetGateway, bool) {
	d, port, addr := candidate.Device, candidate.Interface, candidate.Prefix
	prefix := addr.Masked()
	if prefix.Bits() <= 0 || !subnetHost(prefix, ip) || !subnetHost(prefix, addr.Addr()) {
		return RouteOwner{}, nil, false
	}
	t := d.L3.Table(vrf, swtele.RouteFamily(ip))
	at := d.CollectedAt(swtele.DimAddresses)
	if t == nil || !t.Coverage.Complete() || !d.Usable(swtele.DimAddresses) || at.IsZero() {
		return RouteOwner{}, nil, false
	}
	win, ok := (observationWindow{at, at}).add(skew, t.ObservedAt)
	if !ok {
		return RouteOwner{}, nil, false
	}
	source := t.Source()
	cover := connectedSubnet(t, prefix, source, port.Name)
	if len(cover.Choices) == 0 {
		return RouteOwner{}, nil, false
	}
	owner := RouteOwner{Device: d.Name(), Mgmt: d.Identity.Mgmt, VRF: vrf, Interface: port.Name, Address: addr, ObservedAt: at}
	r := routeQuery{ctx: c, device: d, family: t.Family, skew: skew}
	return owner, r.subnetGateways(t, prefix, &cover, source, win), true
}

func subnetHost(prefix netip.Prefix, ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && prefix.Contains(ip) &&
		(!ip.Is4() || prefix.Bits() >= 31 || ip != prefix.Addr() && prefix.Contains(ip.Next()))
}
