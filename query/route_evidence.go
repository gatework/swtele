package query

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/swtele"
)

// RouteEgress describes the last local lookup. On a connected route NextHop
// is the address being resolved on the link, including a recursive next hop.
type RouteEgress struct {
	VRF         string         `json:"vrf"`
	Addresses   []netip.Prefix `json:"addresses,omitempty"`
	AddressesAt time.Time      `json:"addresses_observed_at,omitzero"`
	NextHop     netip.Addr     `json:"next_hop,omitzero"`
	Peers       []RoutePeer    `json:"peers,omitempty"`
	Owners      []RouteOwner   `json:"owners,omitempty"`
}

// RoutePeer is an established session whose observed endpoint matches the
// resolved address. It need not be the origin of the route or the LLDP peer.
type RoutePeer struct {
	swtele.Peer
	ObservedAt time.Time `json:"observed_at"`
}

// RouteOwner identifies an observed interface carrying the exact queried IP.
// Several devices or interfaces may legitimately claim the same address.
type RouteOwner struct {
	Device     string       `json:"device"`
	Mgmt       netip.Addr   `json:"mgmt"`
	VRF        string       `json:"vrf"`
	Interface  string       `json:"interface"`
	Address    netip.Prefix `json:"address"`
	ObservedAt time.Time    `json:"observed_at"`
}

func (r *routeQuery) subnetBoundary(vrf string, row RouteRow, win observationWindow) *RouteSubnetBoundary {
	ip := row.Destination
	if !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return nil
	}
	// A host route can be installed independently of the interface subnet.
	// A /32 needs an explicit direct route protocol to tie it to that subnet.
	if row.Protocol != "connected" && row.Protocol != "direct" && (row.Protocol != "" || row.Prefix.IsSingleIP()) {
		return nil
	}
	d := r.device
	at := d.CollectedAt(swtele.DimAddresses)
	p := d.Interfaces.Get(row.LogicalPort)
	if p == nil || cmp.Or(p.VRF, "default") != cmp.Or(vrf, "default") || at.IsZero() || !d.Coverage.Complete(swtele.DimAddresses) {
		return nil
	}
	if _, ok := win.add(r.skew, at); !ok {
		return nil
	}
	var best netip.Prefix
	for _, a := range p.Addresses {
		if addr := a.Prefix.Addr(); !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		if a.Prefix.Addr() == ip {
			return nil
		}
		if a.Prefix.Contains(ip) && (a.Prefix.Bits() > best.Bits() || a.Prefix.Bits() == best.Bits() && a.Prefix.Compare(best) < 0) {
			best = a.Prefix
		}
	}
	if !best.IsValid() || best.Bits() == 0 || best.Bits() >= 31 || !row.Prefix.IsSingleIP() && row.Prefix != best.Masked() {
		return nil
	}
	switch {
	case ip == best.Masked().Addr():
		return &RouteSubnetBoundary{"network", best, at}
	case !best.Contains(ip.Next()):
		return &RouteSubnetBoundary{"directed_broadcast", best, at}
	}
	return nil
}

func (c Context) routeAddressOwners(ip netip.Addr, vrf string, win observationWindow, skew time.Duration) []RouteOwner {
	var owners []RouteOwner
	ip = ip.Unmap()
	if c.Ledger == nil || !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return owners
	}
	for _, candidate := range c.Ledger.AddressOwners(ip) {
		d := c.Ledger.ViewOf(candidate)
		at := d.CollectedAt(swtele.DimAddresses)
		if _, ok := win.evidence(skew, d, swtele.DimAddresses); !ok || at.IsZero() {
			continue
		}
		for _, port := range d.Interfaces.All() {
			scope := cmp.Or(port.VRF, "default")
			if vrf != "" && vrf != scope {
				continue
			}
			for _, a := range port.Addresses {
				if a.Prefix.Addr().Unmap() == ip {
					owners = append(owners, RouteOwner{Device: d.Name(), Mgmt: d.Identity.Mgmt, VRF: scope, Interface: port.Name, Address: a.Prefix, ObservedAt: at})
				}
			}
		}
	}
	slices.SortFunc(owners, func(a, b RouteOwner) int {
		return cmp.Or(a.Mgmt.Compare(b.Mgmt), cmp.Compare(a.VRF, b.VRF), cmp.Compare(a.Interface, b.Interface), a.Address.Compare(b.Address))
	})
	return slices.Compact(owners)
}

func (r *routeQuery) egressEvidence(vrf, name string, next netip.Addr, win observationWindow, ports []RoutePort) *RouteEgress {
	e := &RouteEgress{VRF: cmp.Or(vrf, "default"), NextHop: next}
	local := r.device.Interfaces.Get(name)
	if local != nil && local.VRF != "" && local.VRF != e.VRF {
		return e
	}
	if w, ok := win.evidence(r.skew, r.device, swtele.DimAddresses); ok && local != nil &&
		!r.device.CollectedAt(swtele.DimAddresses).IsZero() && cmp.Or(local.VRF, "default") == e.VRF {
		for _, a := range local.Addresses {
			ip := a.Prefix.Addr()
			if a.Prefix.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && swtele.RouteFamily(ip) == r.family && !slices.Contains(e.Addresses, a.Prefix) {
				e.Addresses = append(e.Addresses, a.Prefix)
			}
		}
		if len(e.Addresses) > 0 {
			e.AddressesAt = r.device.CollectedAt(swtele.DimAddresses)
			win = w
		}
	}
	if !next.IsValid() || next.IsUnspecified() || next.IsMulticast() {
		return e
	}
	for _, peer := range r.device.L3.Peers {
		if !r.egressPeer(peer, e.VRF, name, next, win) {
			continue
		}
		peer.VRF = e.VRF
		e.Peers = append(e.Peers, RoutePeer{Peer: peer, ObservedAt: r.device.CollectedAt(peer.Dimension())})
	}
	for _, owner := range r.ctx.routeAddressOwners(next, "", win, r.skew) {
		if owner.Mgmt == r.device.Identity.Mgmt {
			continue
		}
		if (owner.VRF != e.VRF || next.IsLinkLocalUnicast()) && !r.linkedOwner(owner, name, ports, win) {
			continue
		}
		e.Owners = append(e.Owners, owner)
	}
	return e
}

func (r *routeQuery) egressPeer(p swtele.Peer, vrf, name string, next netip.Addr, win observationWindow) bool {
	if !p.Established || p.Dimension() == "" || p.Address.Unmap() != next || cmp.Or(peerVRF(r.device, p), "default") != vrf {
		return false
	}
	family := strings.ToLower(p.Family)
	if family != "" && family != r.family && family != r.family+" unicast" {
		return false
	}
	if p.Interface != "" && swtele.InterfaceKey(p.Interface) != swtele.InterfaceKey(name) || next.IsLinkLocalUnicast() && p.Interface == "" {
		return false
	}
	// An unscoped session inherits a named VRF only from its observed port.
	if p.VRF == "" && vrf != "default" {
		var ok bool
		win, ok = win.evidence(r.skew, r.device, swtele.DimAddresses)
		if !ok {
			return false
		}
	}
	_, ok := win.evidence(r.skew, r.device, p.Dimension())
	return ok && !r.device.CollectedAt(p.Dimension()).IsZero()
}

// A reciprocal link between the routed interfaces scopes a link-local address
// and can join two routers that use different local names for the transit VRF.
func (r *routeQuery) linkedOwner(owner RouteOwner, out string, ports []RoutePort, win observationWindow) bool {
	remote := r.ctx.Ledger.ByMgmt(owner.Mgmt)
	if remote == nil {
		return false
	}
	win, ok := win.evidence(r.skew, r.device, swtele.DimInterfaces, swtele.DimNeighbors)
	if !ok {
		return false
	}
	win, ok = win.evidence(r.skew, remote, swtele.DimNeighbors, swtele.DimAddresses)
	if !ok {
		return false
	}
	for _, p := range ports {
		if p.NeighborMgmt != owner.Mgmt {
			continue
		}
		w := win
		if swtele.InterfaceKey(out) != swtele.InterfaceKey(p.Name) {
			w, ok = w.evidence(r.skew, r.device, swtele.DimAggregates)
			if !ok || !selectedPeerMember(r.device.Aggregate(out), p.Name) {
				continue
			}
		}
		if swtele.InterfaceKey(owner.Interface) == swtele.InterfaceKey(p.NeighborPort) {
			return true
		}
		if _, ok := w.evidence(r.skew, remote, swtele.DimAggregates); ok && selectedPeerMember(remote.Aggregate(owner.Interface), p.NeighborPort) {
			return true
		}
	}
	return false
}
