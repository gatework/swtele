package workflow

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/topology"
)

type goal struct {
	device    *swtele.Device
	kind, gap string
	window    topology.Window
}

func (w *withdrawal) analyze(ctx context.Context) error {
	origins := w.origins()
	for _, origin := range origins {
		vlans := w.vlans(origin)
		for _, vlan := range slices.Sorted(maps.Keys(vlans)) {
			if err := ctx.Err(); err != nil {
				return err
			}
			for _, target := range w.goals(origin, vlan) {
				if len(w.report.Paths) >= maxNetworkItems || w.budget <= 0 {
					w.gap("traversal_limit")
					return nil
				}
				row := w.checkPath(ctx, origin, target, vlan)
				row.EdgePorts = vlans[vlan]
				w.report.Paths = append(w.report.Paths, row)
				if err := ctx.Err(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Include the local attachment even when an uplink has no downstream LLDP
// entries. Only the first hop is filtered by the maintenance object.
func (w *withdrawal) origins() []*swtele.Device {
	seen := map[*swtele.Device]bool{w.root: true}
	nodes := []*swtele.Device{w.root}
	for n := 0; n < len(nodes); n++ {
		d := nodes[n]
		for _, l := range w.v.Graph.LinksOf(d) {
			if d == w.root && !w.affected(l.A) {
				continue
			}
			peer := l.B.Device
			if peer == nil || seen[peer] {
				continue
			}
			if _, gap := w.v.checkedLink(w.obs, topology.Window{}, l); gap != "" {
				w.gap(gap)
				continue
			}
			switch topology.CompareTier(d, peer) {
			case -1:
				continue
			case 0:
				w.gap("direction_unknown")
				continue
			}
			if len(nodes) >= maxNetworkItems {
				w.gap("traversal_limit")
				return nodes
			}
			nodes = append(nodes, peer)
			seen[peer] = true
		}
	}
	return nodes
}

func (w *withdrawal) affected(e topology.End) bool {
	if e.Device != w.root {
		return false
	}
	if w.port == "" || swtele.InterfaceKey(e.Port) == w.port {
		return true
	}
	if w.group == "" {
		return false
	}
	if swtele.InterfaceKey(e.Port) == w.group {
		return true
	}
	if a := w.root.Aggregate(w.group); a != nil {
		for _, member := range a.Members {
			if swtele.InterfaceKey(member.Port) == swtele.InterfaceKey(e.Port) {
				return true
			}
		}
	}
	return false
}

// Scope defaults to actual endpoint VLANs. A bare trunk PVID or the set of
// all allowed tags alone is not a list of attached users.
func (w *withdrawal) vlans(d *swtele.Device) map[int]int {
	out := map[int]int{}
	if w.opts.VLAN != 0 {
		out[w.opts.VLAN] = 0
	}
	for _, i := range d.Interfaces.All() {
		if i.Switching == nil || i.Switching.Mode != swtele.ModeAccess || !i.Up() || i.Admin == swtele.StateDown || i.Aggregate != "" || w.v.Graph.Role(d, i.Name) != topology.RoleEdge {
			continue
		}
		id, ok := i.Switching.PVID.Get()
		if !ok || id < 1 || id > 4094 {
			w.gap("vlan_unknown")
			continue
		}
		if w.opts.VLAN == 0 || id == w.opts.VLAN {
			out[id]++
		}
	}
	if len(out) == 0 {
		for _, mac := range d.L2.MACs {
			if mac.OnPort() && mac.VLAN >= 1 && mac.VLAN <= 4094 {
				out[mac.VLAN] = 0
			}
		}
		if len(out) > 0 {
			w.gap(w.ref(d, swtele.DimMAC).Gap)
		}
	}
	if len(out) == 0 {
		for _, sub := range w.opts.Network.Subnets {
			if sub.VLAN > 0 && sub.VLAN <= 4094 && w.scopeMatch(sub, d) {
				out[sub.VLAN] = 0
			}
		}
	}
	if len(out) == 0 {
		out[0] = 0
		w.gap("vlan_unknown")
	}
	return out
}

func (w *withdrawal) scopeMatch(sub catalog.Subnet, d *swtele.Device) bool {
	for _, s := range w.opts.Network.Scopes {
		if s.ID == sub.Scope && s.ID != "" && (s.Site == "" || s.Site == d.Identity.Site) {
			for _, node := range w.opts.Network.Nodes {
				if node.Mgmt == d.Identity.Mgmt.String() && node.Scope != "" && node.Scope != s.ID {
					return false
				}
			}
			return true
		}
	}
	return false
}

// A declared address must have one observed active owner, on the same VLAN,
// in the same scope. A proxy ARP entry or core role never proves ownership.
func (w *withdrawal) goals(d *swtele.Device, vlan int) []goal {
	var matches []catalog.Subnet
	if vlan != 0 {
		for _, sub := range w.opts.Network.Subnets {
			if sub.VLAN == vlan && sub.Gateway != "" && w.scopeMatch(sub, d) {
				matches = append(matches, sub)
			}
		}
	}
	gap := "gateway_unverified"
	if len(matches) > 1 {
		gap = "gateway_ambiguous"
	}
	if len(matches) == 1 {
		g := w.gateway(d, matches[0])
		if g.device != nil {
			return []goal{g}
		}
		gap = g.gap
	}
	var targets []goal
	for _, peer := range w.v.Ledger.Devices() {
		if topology.Tier(peer) != 3 || peer == d || peer.Identity.Site != d.Identity.Site {
			continue
		}
		targets = append(targets, goal{device: peer, kind: "core_topology", gap: gap})
	}
	if len(targets) == 0 {
		return []goal{{kind: "unverified", gap: gap}}
	}
	return targets
}

func (w *withdrawal) gateway(d *swtele.Device, sub catalog.Subnet) goal {
	invalid := goal{gap: "gateway_unverified"}
	addr, err := netip.ParseAddr(sub.Gateway)
	prefix, e := catalog.ParsePrefix(sub.CIDR)
	if err != nil || e != nil || !prefix.Contains(addr.Unmap()) {
		return invalid
	}
	var vrf string
	for _, scope := range w.opts.Network.Scopes {
		if scope.ID == sub.Scope {
			vrf = scope.VRF
		}
	}
	var owner *swtele.Device
	var match *swtele.Interface
	for _, peer := range w.v.Ledger.Devices() {
		if peer.Identity.Site != d.Identity.Site || !w.scopeMatch(sub, peer) {
			continue
		}
		for _, i := range peer.Interfaces.All() {
			if i.Kind != swtele.KindSVI || !i.VLANID.OK || i.VLANID.V != sub.VLAN || !strings.EqualFold(vrf, i.VRF) {
				continue
			}
			if !slices.ContainsFunc(i.Addresses, func(a swtele.IfAddr) bool { return a.Prefix.Addr().Unmap() == addr.Unmap() }) {
				continue
			}
			if owner != nil {
				return goal{gap: "gateway_ambiguous"}
			}
			owner, match = peer, i
		}
	}
	if owner == nil || !match.Up() || match.Admin == swtele.StateDown || match.Protocol == swtele.StateDown {
		return invalid
	}
	if sub.Interface != "" && swtele.InterfaceKey(sub.Interface) != match.Key() {
		return invalid
	}
	if sub.Node != "" && !slices.ContainsFunc(w.opts.Network.Nodes, func(n catalog.Node) bool { return n.ID == sub.Node && n.Mgmt == owner.Identity.Mgmt.String() }) {
		return invalid
	}
	a, b := w.ref(owner, swtele.DimInterfaces), w.ref(owner, swtele.DimAddresses)
	window, ok := topology.Window{}.With(a.ObservedAt).Add(b.ObservedAt, w.v.Manifest.ObservationSkew)
	if a.Gap != "" || b.Gap != "" || !ok {
		return invalid
	}
	return goal{device: owner, kind: "gateway", window: window}
}
