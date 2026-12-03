package query

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

func (r *routeQuery) egress(vrf string, ip netip.Addr, name string, win observationWindow) ([]RoutePort, string) {
	d := r.device
	p := d.Interfaces.Get(name)
	if p == nil {
		return nil, "缺少出接口运行记录"
	}
	win, ok := win.evidence(r.skew, d, swtele.DimInterfaces)
	if !ok {
		return nil, "接口运行证据不可用或超出关联窗口"
	}
	if p.VRF != "" && p.VRF != cmp.Or(vrf, "default") {
		return nil, "出接口的 VRF 与路由不符"
	}
	if routePortDown(p) {
		return nil, "出接口已停用"
	}
	if p.Kind == swtele.KindSVI {
		if !ip.Is4() {
			return nil, "缺少 IPv6 邻居到二层端口的绑定证据"
		}
		win, ok = win.evidence(r.skew, d, swtele.DimARP, swtele.DimMAC)
		if !ok || !d.Coverage.Complete(swtele.DimARP, swtele.DimMAC) {
			return nil, "ARP 或 MAC 表覆盖不完整或超出关联窗口"
		}
		p, win = r.sviPort(p, vrf, ip, win)
		if p == nil {
			return nil, "该 VLAN 的 ARP 和 MAC 表未能确定唯一出端口"
		}
	}
	if base, suffix, dotted := strings.Cut(p.Name, "."); dotted {
		if _, err := strconv.ParseUint(suffix, 10, 32); err != nil {
			return nil, "无法识别子接口的父接口"
		}
		p = d.Interfaces.Get(base)
		if p == nil {
			return nil, "缺少子接口的父接口运行记录"
		}
	}
	if routePortDown(p) {
		return nil, "物理出口或父接口已停用"
	}
	if p.Kind == swtele.KindPhysical || p.Kind == swtele.KindMgmt {
		return []RoutePort{r.physicalPort(p.Name, win)}, ""
	}
	a := d.Aggregate(p.Name)
	if a == nil {
		return nil, "缺少逻辑出口到物理端口的对应关系"
	}
	win, ok = win.evidence(r.skew, d, swtele.DimAggregates)
	if !ok {
		return nil, "聚合成员证据不可用或超出关联窗口"
	}
	var ports []RoutePort
	for _, m := range a.Selected() {
		member := d.Interfaces.Get(m.Port)
		if member != nil && (routePortDown(member) || member.Aggregate != "" && swtele.InterfaceKey(member.Aggregate) != p.Key()) {
			continue
		}
		ports = append(ports, r.physicalPort(m.Port, win))
	}
	slices.SortFunc(ports, func(a, b RoutePort) int { return cmp.Compare(a.Name, b.Name) })
	if len(ports) == 0 {
		return nil, "缺少可转发的选中聚合成员"
	}
	return slices.Compact(ports), "选中的聚合成员，逐流出口取决于散列"
}

func routePortDown(p *swtele.Interface) bool {
	return p.Admin == swtele.StateDown || p.Oper != swtele.StateUnknown && p.Oper != swtele.StateUp
}

func (r *routeQuery) physicalPort(name string, win observationWindow) RoutePort {
	port := RoutePort{Name: name}
	if r.ctx.Graph == nil {
		return port
	}
	for l := range r.ctx.Graph.LinksOn(r.device, name) {
		if l.State != topology.Confirmed || l.B.Device == nil || swtele.InterfaceKey(l.A.Port) != swtele.InterfaceKey(name) {
			continue
		}
		localWindow, ok := win.evidence(r.skew, r.device, swtele.DimNeighbors)
		if !ok {
			continue
		}
		if _, ok = localWindow.evidence(r.skew, l.B.Device, swtele.DimNeighbors); !ok {
			continue
		}
		if port.NeighborMgmt.IsValid() && (port.NeighborMgmt != l.B.Device.Identity.Mgmt || swtele.InterfaceKey(port.NeighborPort) != swtele.InterfaceKey(l.B.Port)) {
			return RoutePort{Name: name}
		}
		port.Neighbor, port.NeighborMgmt, port.NeighborPort = l.B.Device.Name(), l.B.Device.Identity.Mgmt, l.B.Port
	}
	return port
}

// An SVI can carry a next hop through many VLAN members. Its actual egress
// needs an address binding and a local FDB observation in the same VLAN.
func (r *routeQuery) sviPort(svi *swtele.Interface, vrf string, ip netip.Addr, win observationWindow) (*swtele.Interface, observationWindow) {
	id, named := svi.VLANID.Get()
	if named {
		var ok bool
		win, ok = win.evidence(r.skew, r.device, swtele.DimAddresses)
		if !ok {
			return nil, win
		}
	} else {
		id, _ = strconv.Atoi(strings.TrimPrefix(svi.Key(), "vlan"))
	}
	if id <= 0 || id > 4094 {
		return nil, win
	}
	var bound swtele.MAC
	var arpPorts []string
	for _, ref := range r.ctx.Ledger.ARP(ip) {
		e := ref.Entry
		if ref.Device != r.device || !r.sviBinding(svi, vrf, id, e) {
			continue
		}
		if !bound.IsZero() && bound != e.MAC {
			return nil, win
		}
		bound = e.MAC
		if e.Interface != "" && swtele.InterfaceKey(e.Interface) != svi.Key() {
			arpPorts = append(arpPorts, e.Interface)
		}
	}
	if bound.IsZero() {
		return nil, win
	}
	learned := r.learnedPort(id, bound)
	if learned == nil {
		return nil, win
	}
	for _, port := range arpPorts {
		if swtele.InterfaceKey(port) == learned.Key() {
			continue
		}
		// Some tables name an individual member while others report the group.
		var ok bool
		win, ok = win.evidence(r.skew, r.device, swtele.DimAggregates)
		if !ok || !r.selectedMember(learned.Name, port) && !r.selectedMember(port, learned.Name) {
			return nil, win
		}
	}
	return learned, win
}

// Comware can report the learning port instead of the SVI in an ARP row.
// Use the local VLAN only when that port is compatible with an L2 binding.
func (r *routeQuery) sviBinding(svi *swtele.Interface, vrf string, vlan int, e swtele.ARPEntry) bool {
	if e.Incomplete || e.MAC.IsZero() || e.MAC.Multicast() || cmp.Or(e.VRF, svi.VRF, "default") != cmp.Or(vrf, "default") {
		return false
	}
	if swtele.InterfaceKey(e.Interface) == svi.Key() {
		return e.VLAN == 0 || e.VLAN == vlan
	}
	if e.VLAN != vlan {
		return false
	}
	if e.Interface == "" {
		return true
	}
	port := r.device.Interfaces.Get(e.Interface)
	return port != nil && (port.Kind == swtele.KindPhysical || port.Kind == swtele.KindAggregate) &&
		len(port.Addresses) == 0 && (port.Switching == nil || port.Switching.Mode != swtele.ModeRouted) && (port.VRF == "" || port.VRF == cmp.Or(vrf, "default"))
}

func (r *routeQuery) selectedMember(group, port string) bool {
	a := r.device.Aggregate(group)
	return a != nil && slices.ContainsFunc(a.Members, func(m swtele.AggMember) bool {
		return m.Selected && swtele.InterfaceKey(m.Port) == swtele.InterfaceKey(port)
	})
}

func (r *routeQuery) learnedPort(vlan int, mac swtele.MAC) *swtele.Interface {
	var learned string
	for _, ref := range r.ctx.Ledger.MACs(mac) {
		e := ref.Entry
		if ref.Device != r.device || e.VLAN != vlan || !e.OnPort() {
			continue
		}
		if learned != "" && swtele.InterfaceKey(learned) != swtele.InterfaceKey(e.Port) {
			return nil
		}
		learned = e.Port
	}

	return r.device.Interfaces.Get(learned)
}
