package query

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/swtele"
)

// SubnetGateway is a default next hop used by this reporting device on the
// queried connected network. Owners carry independently observed interface IPs.
type SubnetGateway struct {
	Address   netip.Addr   `json:"address"`
	Interface string       `json:"interface"`
	ARP       swtele.MAC   `json:"arp_mac,omitzero"`
	Owners    []RouteOwner `json:"owners,omitempty"`
}

// Read the subnet entry itself. A more specific host route can coexist on the same interface.
func connectedSubnet(t *swtele.ForwardingTable, prefix netip.Prefix, source, name string) RoutePrefixEntry {
	cover := RoutePrefixEntry{Prefix: prefix}
	port, vrf := swtele.InterfaceKey(name), cmp.Or(t.VRF, "default")
	for _, e := range t.Entries {
		if e.Prefix != prefix || !e.Eligible(source) || e.PendingSelection() || !e.Direct() {
			continue
		}
		for _, h := range e.NextHops {
			if h.Action == "connected" && !h.Address.IsValid() && swtele.InterfaceKey(h.Interface) == port && cmp.Or(h.VRF, vrf) == vrf {
				cover.Choices = append(cover.Choices, RoutePrefixChoice{Protocol: e.Protocol, NextHop: h})
			}
		}
	}
	return cover
}

func (r *routeQuery) subnetGateways(t *swtele.ForwardingTable, dest netip.Prefix, cover *RoutePrefixEntry, source string, win observationWindow) []SubnetGateway {
	if cover.Prefix != dest || dest.IsSingleIP() || dest.Bits() == 0 || cover.Selection != "" {
		return nil
	}
	var links []string
	for _, choice := range cover.Choices {
		if choice.NextHop.Action == "connected" && choice.NextHop.Interface != "" {
			links = append(links, choice.NextHop.Interface)
		}
	}
	if len(links) == 0 {
		return nil
	}
	vrf := cmp.Or(t.VRF, "default")
	var gateways []SubnetGateway
	for _, entry := range t.Entries {
		if entry.Prefix.Bits() != 0 || !entry.Eligible(source) || entry.PendingSelection() {
			continue
		}
		for _, hop := range entry.NextHops {
			ip := hop.Address
			if !subnetNextHop(dest, vrf, hop) {
				continue
			}
			for _, name := range links {
				if !gatewayOnInterface(t, hop, name) || slices.ContainsFunc(gateways, func(g SubnetGateway) bool {
					return g.Address == ip && swtele.InterfaceKey(g.Interface) == swtele.InterfaceKey(name)
				}) {
					continue
				}
				gateways = append(gateways, r.subnetGateway(vrf, name, ip, win))
			}
		}
	}
	return gateways
}

func subnetNextHop(dest netip.Prefix, vrf string, hop swtele.NextHop) bool {
	ip := hop.Address
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && cmp.Or(hop.VRF, vrf) == vrf &&
		(dest.Contains(ip) || ip.Is6() && ip.IsLinkLocalUnicast())
}

func gatewayOnInterface(t *swtele.ForwardingTable, hop swtele.NextHop, name string) bool {
	switch hop.Action {
	case "via":
		return swtele.InterfaceKey(hop.Interface) == swtele.InterfaceKey(name)
	case "recursive":
		entries, _ := t.LongestMatch(hop.Address)
		for _, e := range entries {
			if e.PendingSelection() {
				continue
			}
			for _, next := range e.NextHops {
				if next.Action == "connected" && swtele.InterfaceKey(next.Interface) == swtele.InterfaceKey(name) {
					return true
				}
			}
		}
	}
	return false
}

func (r *routeQuery) subnetGateway(vrf, name string, ip netip.Addr, win observationWindow) SubnetGateway {
	g := SubnetGateway{Address: ip, Interface: name}
	local := r.device.Interfaces.Get(name)
	if local == nil || local.VRF != "" && local.VRF != vrf {
		return g
	}
	arpWin, usable := win.evidence(r.skew, r.device, swtele.DimARP)
	if usable && ip.Is4() && r.ctx.Ledger != nil {
		var conflict bool
		g.ARP, conflict = r.gatewayMAC(vrf, local, ip, arpWin)
		if conflict {
			return g
		}
	}
	for _, owner := range r.ctx.routeAddressOwners(ip, "", win, r.skew) {
		if owner.Mgmt == r.device.Identity.Mgmt {
			continue
		}
		if !g.ARP.IsZero() {
			remote := r.ctx.Ledger.ByMgmt(owner.Mgmt)
			w, ok := arpWin.add(r.skew, owner.ObservedAt)
			if _, fresh := w.evidence(r.skew, remote, swtele.DimInterfaces); fresh && ok {
				port := remote.Interfaces.Get(owner.Interface)
				if port != nil && !port.MAC.IsZero() {
					if g.ARP == port.MAC {
						g.Owners = append(g.Owners, owner)
					}
					continue
				}
			}
		}
		if owner.VRF == vrf && !ip.IsLinkLocalUnicast() {
			g.Owners = append(g.Owners, owner)
		}
	}
	return g
}

func (r *routeQuery) gatewayMAC(vrf string, port *swtele.Interface, ip netip.Addr, win observationWindow) (swtele.MAC, bool) {
	vlan := port.VLANID.Or(0)
	if vlan == 0 && port.Kind == swtele.KindSVI {
		vlan, _ = strconv.Atoi(strings.TrimPrefix(port.Key(), "vlan"))
	}
	var mac swtele.MAC
	for _, ref := range r.ctx.Ledger.ARP(ip) {
		e := ref.Entry
		if ref.Device != r.device || e.Incomplete || e.MAC.IsZero() || e.MAC.Multicast() {
			continue
		}
		scope := cmp.Or(e.VRF, port.VRF)
		if scope == "" {
			scope = r.gatewayInterfaceScope(port, ip, win)
		}
		if scope != vrf {
			continue
		}
		bound := swtele.InterfaceKey(e.Interface) == port.Key() && (e.VLAN == 0 || vlan == 0 || vlan == e.VLAN)
		if !bound && !(vlan > 0 && r.sviBinding(port, vrf, vlan, e)) {
			continue
		}
		if !mac.IsZero() && mac != e.MAC {
			return swtele.MAC{}, true
		}
		mac = e.MAC
	}
	return mac, false
}

// Some platforms name the routed port in ARP but omit the VRF on both the
// port and the binding. The installed route must identify a unique table.
func (r *routeQuery) gatewayInterfaceScope(port *swtele.Interface, ip netip.Addr, win observationWindow) string {
	var scope string
	for i := range r.device.L3.Forwarding {
		t := &r.device.L3.Forwarding[i]
		if t.Family != r.family {
			continue
		}
		if _, ok := win.add(r.skew, t.ObservedAt); !ok || !t.Coverage.Complete() {
			return ""
		}
		entries, _ := t.LongestMatch(ip)
		for _, e := range entries {
			if e.PendingSelection() {
				return ""
			}
			if !slices.ContainsFunc(e.NextHops, func(h swtele.NextHop) bool {
				return h.Action == "connected" && swtele.InterfaceKey(h.Interface) == port.Key()
			}) {
				continue
			}
			name := cmp.Or(t.VRF, "default")
			if scope != "" && scope != name {
				return ""
			}
			scope = name
		}
	}
	return scope
}
