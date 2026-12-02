package path

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

// RouteStep is a lookup observed on one router. Recursive lookups on the
// same router remain separate from forwarding to a different router.
type RouteStep struct {
	swtele.NextHop `json:"next_hop"`

	Device     string          `json:"device"`
	Mgmt       netip.Addr      `json:"mgmt"`
	VRF        string          `json:"vrf"`
	Lookup     netip.Addr      `json:"lookup"`
	Prefix     netip.Prefix    `json:"prefix"`
	Protocol   swtele.Protocol `json:"protocol,omitempty"`
	Source     string          `json:"source"`
	ObservedAt time.Time       `json:"observed_at"`
}

// RouteStop identifies the precise lookup or terminal reached by a branch.
type RouteStop struct {
	Device string     `json:"device"`
	Mgmt   netip.Addr `json:"mgmt"`
	VRF    string     `json:"vrf"`
	Lookup netip.Addr `json:"lookup"`
	Reason string     `json:"reason"`
}

// RouteBranch is one possible sequence of routing decisions beginning at a
// source gateway. Delivered means it joins a known destination attachment.
type RouteBranch struct {
	Gateway   locate.Gateway `json:"gateway"`
	Steps     []RouteStep    `json:"steps,omitempty"`
	Stop      RouteStop      `json:"stop"`
	Delivered bool           `json:"delivered,omitempty"`
}

type routeKey struct {
	host *swtele.Device
	vrf  string
	ip   netip.Addr
}

func (k routeKey) stop(reason string) RouteStop {
	return RouteStop{k.host.Name(), k.host.Identity.Mgmt, cmp.Or(k.vrf, "default"), k.ip, reason}
}

type routingWalk struct {
	tracer   *Tracer
	result   *Result
	target   netip.Addr
	source   locate.Gateway
	skew     time.Duration
	visiting map[routeKey]bool
	owners   map[netip.Addr][]routeInterface
}

// traceRoutes follows all available source gateways independently. It never
// joins two access branches on the strength of a static configuration.
func (t *Tracer) traceRoutes(r *Result) {
	if !r.To.IP.Is4() || len(r.From.Gateways) == 0 {
		return
	}
	w := routingWalk{tracer: t, result: r, target: r.To.IP, skew: t.x.ObservationSkew(), visiting: make(map[routeKey]bool)}
	for _, gw := range r.From.Gateways {
		host := t.l.Device(gw.Mgmt)
		if host == nil {
			continue
		}
		w.source = gw
		key := routeKey{host, routingVRF(gw.VRF), w.target}
		win := accessWindow(sampleWindow{}, r.From, gw)
		w.follow(key, win, nil)
	}
}

func routingVRF(vrf string) string {
	if vrf == "default" {
		return ""
	}
	return vrf
}

func (w *routingWalk) finish(key routeKey, steps []RouteStep, reason string, delivered bool) {
	if len(w.result.Routes) >= 64 {
		w.result.RoutesTruncated = true
		return
	}
	w.result.Routes = append(w.result.Routes, RouteBranch{Gateway: w.source, Steps: slices.Clone(steps), Stop: key.stop(reason), Delivered: delivered})
}

func (w *routingWalk) follow(key routeKey, win sampleWindow, steps []RouteStep) {
	if len(w.result.Routes) >= 64 {
		w.result.RoutesTruncated = true
		return
	}
	if len(steps) >= 64 {
		w.finish(key, steps, "达到单分支 64 次路由查询上限", false)
		return
	}
	if w.visiting[key] {
		w.finish(key, steps, "下一跳形成环路，重复访问此设备、VRF 和查询地址", false)
		return
	}
	w.visiting[key] = true
	defer delete(w.visiting, key)
	tab := tableFor(key.host, key.vrf)
	if tab == nil {
		w.finish(key, steps, "缺少该 VRF 的 IPv4 运行转发表", false)
		return
	}
	if !tab.Coverage.Complete() {
		w.finish(key, steps, "转发表覆盖不完整，无法确认最长匹配", false)
		return
	}
	win = win.add(tab.ObservedAt)
	if tab.ObservedAt.IsZero() || w.expired(win) {
		w.finish(key, steps, "转发表采样时间未知或超出关联窗口", false)
		return
	}
	entries, source := bestRoutes(tab, key.ip)
	if len(entries) == 0 {
		w.finish(key, steps, "完整转发表中没有匹配的可用路由", false)
		return
	}
	for _, e := range entries {
		for _, n := range e.NextHops {
			if len(w.result.Routes) >= 64 {
				w.result.RoutesTruncated = true
				return
			}
			h := RouteStep{Device: key.host.Name(), Mgmt: key.host.Identity.Mgmt, VRF: cmp.Or(key.vrf, "default"), Lookup: key.ip,
				Prefix: e.Prefix, Protocol: e.Protocol, Source: source, ObservedAt: tab.ObservedAt, NextHop: n}
			w.advance(key, win, append(steps, h), n)
		}
	}
}

func (w *routingWalk) expired(win sampleWindow) bool {
	return w.skew > 0 && win.last.Sub(win.first) > w.skew
}

func tableFor(d *swtele.Device, vrf string) *swtele.ForwardingTable {
	for i := range d.L3.Forwarding {
		t := &d.L3.Forwarding[i]
		if routingVRF(t.VRF) == vrf && t.Family == "ipv4" {
			return t
		}
	}
	return nil
}

// When this table records installed state, only installed entries are
// eligible. A RIB-only table retains its own selected-route provenance.
func bestRoutes(t *swtele.ForwardingTable, target netip.Addr) ([]swtele.ForwardingEntry, string) {
	fib := slices.ContainsFunc(t.Entries, func(e swtele.ForwardingEntry) bool { return e.Installed.OK })
	source := "rib"
	if fib {
		source = "fib"
	}
	bits := -1
	var best []swtele.ForwardingEntry
	for _, e := range t.Entries {
		eligible := e.Selected.Or(false)
		if fib {
			eligible = e.Installed.Or(false)
		}
		if !eligible || !e.Prefix.Contains(target) || e.Prefix.Bits() < bits {
			continue
		}
		if e.Prefix.Bits() > bits {
			bits = e.Prefix.Bits()
			best = best[:0]
		}
		best = append(best, e)
	}
	return best, source
}

func (w *routingWalk) advance(key routeKey, win sampleWindow, steps []RouteStep, n swtele.NextHop) {
	vrf := routingVRF(cmp.Or(n.VRF, key.vrf))
	key.vrf = vrf
	switch n.Action {
	case "discard":
		w.finish(key, steps, "命中丢弃路由", false)
	case "lookup":
		w.follow(key, win, steps)
	case "recursive":
		key.ip = n.Address
		w.follow(key, win, steps)
	case "local":
		matched := w.localDestination(key, n.Interface, win)
		reason := "本地接收路由与目的接口不匹配"
		if matched {
			reason = "到达目的设备的本地接口"
		}
		w.finish(key, steps, reason, matched)
	case "connected":
		if key.ip == w.target {
			w.deliver(key, n.Interface, win, steps)
		} else {
			w.forward(key, key.ip, n.Interface, win, steps)
		}
	case "via":
		w.forward(key, n.Address, n.Interface, win, steps)
	default:
		w.finish(key, steps, "无法解释下一跳动作", false)
	}
}

func (w *routingWalk) localDestination(key routeKey, port string, win sampleWindow) bool {
	to := w.result.To
	if key.ip != w.target || to.Confidence != locate.Device || len(to.Owners) != 1 || w.conflictingGateway(key, port) {
		return false
	}
	o := to.Owners[0]
	at := key.host.CollectedAt(swtele.DimAddresses)
	return o.Mgmt == key.host.Identity.Mgmt.String() && routingVRF(o.VRF) == key.vrf && swtele.InterfaceKey(o.Interface) == swtele.InterfaceKey(port) &&
		ownsInterfaceIP(key.host, port, key.vrf, w.target) && (w.skew <= 0 || !at.IsZero() && !w.expired(win.add(at)))
}

func (w *routingWalk) deliver(key routeKey, port string, win sampleWindow, steps []RouteStep) {
	for _, b := range w.result.ToBranches {
		g := b.Gateway
		if g == nil || b.Reason != "" || g.Mgmt != key.host.Identity.Mgmt.String() || routingVRF(g.VRF) != key.vrf || swtele.InterfaceKey(g.Interface) != swtele.InterfaceKey(port) {
			continue
		}
		if i := key.host.Interfaces.Get(port); i != nil && (portDown(i) || i.VRF != "" && routingVRF(i.VRF) != key.vrf) {
			w.finish(key, steps, "目的网关接口已停用或属于其他 VRF", false)
			return
		}
		if w.conflictingGateway(key, port) {
			w.finish(key, steps, "两个网络范围关联到同一网关接口和 VRF，缺少跨范围转发证据", false)
			return
		}
		if w.expired(accessWindow(win, w.result.To, *g)) {
			w.finish(key, steps, "目的端接入证据超出关联窗口", false)
			return
		}
		w.finish(key, steps, "到达目的网关的直连接口", true)
		return
	}
	w.finish(key, steps, "已到直连网段，目的接入口或网关接口尚未核实", false)
}

func (w *routingWalk) conflictingGateway(key routeKey, port string) bool {
	return distinctScopes(w.result.From, w.result.To) && w.source.Mgmt == key.host.Identity.Mgmt.String() &&
		routingVRF(w.source.VRF) == key.vrf && swtele.InterfaceKey(w.source.Interface) == swtele.InterfaceKey(port)
}

func ownsInterfaceIP(d *swtele.Device, port, vrf string, ip netip.Addr) bool {
	i := d.Interfaces.Get(port)
	return i != nil && !portDown(i) && routingVRF(i.VRF) == vrf && slices.ContainsFunc(i.Addresses, func(a swtele.IfAddr) bool { return a.Prefix.Addr() == ip })
}

func (w *routingWalk) forward(key routeKey, ip netip.Addr, out string, win sampleWindow, steps []RouteStep) {
	peers, adjacent := w.nextOwners(key, ip, out)
	if len(peers) != 1 {
		reason := fmt.Sprintf("下一跳 %s 在此出接口上匹配 %d 个受管路由接口", ip, len(peers))
		if adjacent && len(peers) == 0 {
			reason = fmt.Sprintf("出接口 %s 的双向邻接指向受管三层接口，未在该对端确认下一跳 %s", out, ip)
		}
		w.finish(key, steps, reason, false)
		return
	}
	peer := peers[0]
	srcAt, dstAt := key.host.CollectedAt(swtele.DimAddresses), peer.device.CollectedAt(swtele.DimAddresses)
	win = win.add(srcAt).add(dstAt)
	if w.skew > 0 && (srcAt.IsZero() || dstAt.IsZero() || w.expired(win)) {
		w.finish(key, steps, "下一跳接口地址采样时间未知或超出关联窗口", false)
		return
	}
	if adjacent {
		a, b := key.host.CollectedAt(swtele.DimNeighbors), peer.device.CollectedAt(swtele.DimNeighbors)
		win = win.add(a).add(b)
		if w.skew > 0 && (a.IsZero() || b.IsZero() || w.expired(win)) {
			w.finish(key, steps, "互联端口的邻接记录缺少时间或超出关联窗口", false)
			return
		}
	}
	w.follow(routeKey{peer.device, routingVRF(peer.port.VRF), w.target}, win, steps)
}

type routeInterface struct {
	device *swtele.Device
	port   *swtele.Interface
}

func (w *routingWalk) nextOwners(key routeKey, addr netip.Addr, out string) ([]routeInterface, bool) {
	egress := key.host.Interfaces.Get(out)
	if egress == nil || routingVRF(egress.VRF) != key.vrf || portDown(egress) {
		return nil, false
	}
	if peers, routed := w.tracer.routedNeighbors(key.host, out, addr); routed {
		return peers, true
	}
	if w.owners == nil {
		w.owners = make(map[netip.Addr][]routeInterface)
		for _, d := range w.tracer.l.Devices() {
			for _, port := range d.Interfaces.All() {
				for _, ip := range port.Addresses {
					address := ip.Prefix.Addr()
					owner := routeInterface{d, port}
					if !slices.Contains(w.owners[address], owner) {
						w.owners[address] = append(w.owners[address], owner)
					}
				}
			}
		}
	}
	var subnet []routeInterface
	for _, p := range w.owners[addr] {
		if p.device == key.host || portDown(p.port) {
			continue
		}
		if sharesSubnet(egress, p.port, addr) && routingVRF(p.port.VRF) == key.vrf && p.device.Identity.Site == key.host.Identity.Site {
			subnet = append(subnet, p)
		}
	}
	return subnet, false
}

func portDown(port *swtele.Interface) bool {
	return port.Admin == swtele.StateDown || port.Oper != swtele.StateUnknown && !port.Up()
}

func sharesSubnet(out, in *swtele.Interface, next netip.Addr) bool {
	for _, a := range out.Addresses {
		if !a.Prefix.Contains(next) {
			continue
		}
		for _, b := range in.Addresses {
			if b.Prefix.Addr() == next && b.Prefix.Contains(a.Prefix.Addr()) {
				return true
			}
		}
	}
	return false
}

// A routed neighbor constrains the next hop to its advertised port. A bridge
// with an unnumbered switchport can still carry the subnet to another router.
func (t *Tracer) routedNeighbors(host *swtele.Device, out string, next netip.Addr) ([]routeInterface, bool) {
	var matches []routeInterface
	routed := false
	for _, l := range t.g.LinksOf(host) {
		if l.State != topology.Confirmed || l.B.Device == nil || swtele.InterfaceKey(l.A.Port) != swtele.InterfaceKey(out) {
			continue
		}
		port := l.B.Device.Interfaces.Get(l.B.Port)
		if port == nil || len(port.Addresses) == 0 {
			continue
		}
		routed = true
		if !portDown(port) && slices.ContainsFunc(port.Addresses, func(ip swtele.IfAddr) bool { return ip.Prefix.Addr() == next }) {
			matches = append(matches, routeInterface{l.B.Device, port})
		}
	}
	return matches, routed
}

func (r *Result) summarizeRoutes() {
	if r.Reason != "" {
		return
	}
	if len(r.Routes) == 0 {
		r.Reason = "缺少可关联的源网关或目的 IPv4 地址"
		return
	}
	if r.RoutesTruncated {
		r.Reason = "可选路径超过 64 条，已列出前 64 条"
		return
	}
	for _, b := range r.Routes {
		if !b.Delivered {
			r.Reason = b.Stop.Device + "（" + b.Stop.VRF + "）：" + b.Stop.Reason
			return
		}
		if slices.ContainsFunc(b.Steps, func(s RouteStep) bool { return s.Source == "rib" }) {
			r.Reason = "已查到选中的路由，缺少写入转发表的证据"
			return
		}
	}
	for _, branches := range [][]Branch{r.FromBranches, r.ToBranches} {
		for _, b := range branches {
			if b.Reason != "" || slices.ContainsFunc(b.Hops, func(h Hop) bool { return h.Unchecked }) {
				r.Reason = "三层转发表已接通，两端的二层转发状态待核实"
				return
			}
		}
	}
	if len(r.Routes) > 1 {
		r.Reason = "存在多条可用转发分支，实际选用分支取决于网关或流量散列"
		return
	}
	r.Status = Found
}
