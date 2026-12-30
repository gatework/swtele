package path

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

// Branch is the access segment for one observed terminal port. Hops run in the
// direction of the original query even on a destination branch. A gateway can
// be identified while the intervening physical links are still missing.
type Branch struct {
	Access  locate.Port     `json:"access"`
	Gateway *locate.Gateway `json:"gateway,omitempty"`
	Hops    []Hop           `json:"hops,omitempty"`
	Reason  string          `json:"reason,omitempty"`
}

type endpoint struct {
	device  *swtele.Device
	port    locate.Port
	gateway *locate.Gateway
}

// TraceLocations traces two locations resolved against the tracer's ledger.
// Multiple observed terminal ports remain alternative branches, with no
// traffic-bearing member chosen on the strength of MAC learning alone.
func (t *Tracer) TraceLocations(from, to locate.Location) Result {
	r := t.traceLocations(from, to)
	if r.Status == Found {
		if reason := t.terminalGap(r); reason != "" {
			r.Status, r.Reason = Partial, reason
		}
	}
	if r.Status == Found && t.x.ObservationSkew() > 0 && !t.pathContemporaneous(&r) {
		r.Status = Partial
		r.Reason = "两端接入、互联链路或路由证据的采样时间未知或超出同一关联窗口"
	}
	return r
}

// The first ingress and last egress are outside the link walk. Even a
// same-switch path needs both ports to forward the observed VLAN.
func (t *Tracer) terminalGap(r Result) string {
	for n, end := range []locate.Location{r.From, r.To} {
		p, ok := end.Attachment()
		if !ok {
			continue // A local router address has no terminal switch port.
		}
		side := []string{"源端", "目的端"}[n]
		if end.Confidence == locate.Shared {
			return fmt.Sprintf("%s仅定位到 %s %s，非受管设备下游的转发路径待核实", side, p.Device, p.Interface)
		}
		e := t.endpoints(end)[0]
		a := assessPort(topology.End{Device: e.device, Port: p.Interface}, e.port.VLAN)
		if a.state != "allowed" {
			return fmt.Sprintf("%s %s %s（VLAN %d）%s", side, p.Device, p.Interface, e.port.VLAN, a.reason)
		}
	}
	return ""
}

func (t *Tracer) traceLocations(from, to locate.Location) Result {
	from = t.routedOwner(from)
	to = t.routedOwner(to)
	r := Result{From: from, To: to}
	a, b := t.endpoints(from), t.endpoints(to)
	if from.IP.IsValid() && to.IP.IsValid() && swtele.RouteFamily(from.IP) != swtele.RouteFamily(to.IP) {
		r.FromBranches = t.branches(a, true, len(from.Gateways) > 0)
		r.ToBranches = t.branches(b, false, len(to.Gateways) > 0)
		r.Status, r.Reason = Partial, "两端 IP 地址族不同，缺少地址族转换的运行证据"
		return r
	}
	if len(a) == 0 || len(b) == 0 {
		r.Status = Unlocated
		var missing []string
		if len(a) == 0 {
			missing = append(missing, missingAccess(from))
		}
		if len(b) == 0 {
			missing = append(missing, missingAccess(to))
		}
		r.Reason = strings.Join(missing, "。")
		r.FromBranches = t.branches(a, true, len(from.Gateways) > 0)
		r.ToBranches = t.branches(b, false, len(to.Gateways) > 0)
		t.traceRoutes(&r)
		return r
	}

	ambiguity := accessAmbiguity(from, to)
	scoped := distinctScopes(from, to)
	routed := scoped || separateNetworks(a, b) || t.differentPrefixes(a, b, from, to) || t.routerEndpoint(from, to)
	if ambiguity == "" && !routed {
		left, right := a[0], b[0]
		vlan := max(left.port.VLAN, right.port.VLAN)
		hops, ok := t.walk(left.device, left.port.Interface, right.device, right.port.Interface, vlan)
		if ok {
			r.Hops, r.Status = hops, Found
			return r
		}
		r.Reason = fmt.Sprintf("在 VLAN %d 中找不到连接 %s 与 %s 的已确认链路", vlan, left.device.Name(), right.device.Name())
	}
	r.FromBranches = t.branches(a, true, routed)
	r.ToBranches = t.branches(b, false, routed)
	r.Status = Partial
	r.Reason = cmp.Or(ambiguity, r.Reason)
	if !routed {
		return r
	}
	// For a single shared gateway, preserve the local SVI-to-SVI topology
	// when there is no runtime routing observation. An available table must
	// always take precedence, including a discard or a missing prefix.
	if !to.IP.Is6() && !scoped && ambiguity == "" && len(from.Gateways) == 1 && len(to.Gateways) == 1 &&
		from.Gateways[0].Mgmt == to.Gateways[0].Mgmt && routingVRF(from.Gateways[0].VRF) == routingVRF(to.Gateways[0].VRF) {
		if d := t.l.Device(from.Gateways[0].Mgmt); d != nil && d.L3.Table(routingVRF(from.Gateways[0].VRF), "ipv4") == nil {
			joinGateway(&r)
			return r
		}
	}
	t.traceRoutes(&r)
	summarizeRoutes(&r)
	return r
}

func distinctScopes(from, to locate.Location) bool {
	return from.NetworkScope != "" && to.NetworkScope != "" && from.NetworkScope != to.NetworkScope ||
		from.RoutingVRF != "" && to.RoutingVRF != "" && routingVRF(from.RoutingVRF) != routingVRF(to.RoutingVRF)
}

func missingAccess(l locate.Location) string {
	if len(l.Candidates) == 1 {
		p := l.Candidates[0]
		return fmt.Sprintf("%s 的候选口 %s %s 待核实（%s）", l.Query, p.Device, p.Interface, p.Reason)
	}
	if l.IP.Is6() && l.MAC.IsZero() && len(l.Owners) == 0 {
		return l.Query + " 缺少 IPv6 邻居绑定或受管接口地址归属，无法确认接入口"
	}
	if len(l.Notes) > 0 {
		return fmt.Sprintf("%s 未确认接入口（%s）", l.Query, l.Notes[0])
	}
	if len(l.Gateways)+len(l.Seen) > 0 {
		return l.Query + " 只有地址绑定，尚未找到对应接入口"
	}
	return l.Query + " 缺少可确认接入口的观测"
}

func (t *Tracer) routedOwner(l locate.Location) locate.Location {
	if l.Confidence != locate.Device || len(l.Owners) != 1 || len(l.Gateways) != 0 {
		return l
	}
	owner := l.Owners[0]
	d := t.l.Device(owner.Mgmt)
	if d == nil || owner.Interface == "" || !t.l.Router(d) && len(d.L3.Forwarding) == 0 {
		return l
	}
	l.Gateways = []locate.Gateway{{Device: d.Name(), Mgmt: owner.Mgmt, Interface: owner.Interface, VRF: owner.VRF}}
	return l
}

func (t *Tracer) routerEndpoint(from, to locate.Location) bool {
	family := swtele.RouteFamily(to.IP)
	if from.Confidence != locate.Device && to.Confidence != locate.Device || family == "" {
		return false
	}
	for _, gw := range from.Gateways {
		if d := t.l.Device(gw.Mgmt); d != nil && (to.IP.Is6() || d.L3.Table(routingVRF(gw.VRF), family) != nil) {
			return true
		}
	}
	return false
}

func accessAmbiguity(from, to locate.Location) string {
	switch {
	case len(from.Access) > 1 || len(to.Access) > 1:
		return "存在多个接入口，无法确定实际转发分支"
	case from.Confidence == locate.Ambiguous || to.Confidence == locate.Ambiguous:
		return "观测的作用域或接入位置存在冲突，已知接入段仍需核对"
	case len(from.Access) == 1 && len(to.Access) == 1 && from.Access[0].Mgmt == to.Access[0].Mgmt &&
		swtele.InterfaceKey(from.Access[0].Interface) == swtele.InterfaceKey(to.Access[0].Interface):
		return fmt.Sprintf("两端共用 %s %s，缺少下游转发证据", from.Access[0].Device, from.Access[0].Interface)
	default:
		return ""
	}
}

// endpoints takes only port observations that passed the locator's attachment
// checks. An unresolved ARP conflict or an unclassified FDB port has no branch.
func (t *Tracer) endpoints(l locate.Location) []endpoint {
	ports := l.Access
	switch {
	case l.Confidence == locate.Device && len(ports) == 0:
		query := l.Device // Older location records only retained the display name.
		switch len(l.Owners) {
		case 0:
		case 1:
			query = l.Owners[0].Mgmt
		default:
			return nil
		}
		d := t.l.Device(query)
		if d == nil {
			return nil
		}
		ports = []locate.Port{{Device: d.Name(), Mgmt: d.Identity.Mgmt.String(), Interface: l.Interface}}
	case l.Confidence == locate.Ambiguous:
	default:
		if _, ok := l.Attachment(); !ok {
			return nil
		}
	}
	var out []endpoint
	for _, p := range ports {
		if d := t.l.Device(p.Mgmt); d != nil {
			gw := portGateway(l.Gateways, p)
			if p.VLAN == 0 && gw != nil {
				p.VLAN = gw.VLAN
			}
			if p.VLAN == 0 && l.Confidence == locate.Device {
				if i := d.Interfaces.Get(p.Interface); i != nil && i.Switching != nil && i.Switching.Mode == swtele.ModeAccess {
					p.VLAN = i.Switching.PVID.Or(0)
				}
			}
			out = append(out, endpoint{d, p, gw})
		}
	}
	return out
}

// portGateway first narrows to the observed VLAN. If redundant gateways
// resolve the endpoint, only a unique SVI on the access device can describe
// this local segment. Another device's gateway would require a new choice.
func portGateway(gateways []locate.Gateway, p locate.Port) *locate.Gateway {
	var anyGW, localGW *locate.Gateway
	var total, local int
	for i, g := range gateways {
		if g.VLAN != 0 && p.VLAN != 0 && g.VLAN != p.VLAN {
			continue
		}
		anyGW, total = &gateways[i], total+1
		if g.Mgmt == p.Mgmt {
			localGW, local = &gateways[i], local+1
		}
	}
	switch {
	case total == 1:
		return anyGW
	case local == 1:
		return localGW
	default:
		return nil
	}
}

// commonNetwork returns only the VLAN and VRF shared by all alternatives.
func commonNetwork(ends []endpoint) (vlan int, vrf string, knownVRF bool) {
	vlan = ends[0].port.VLAN
	if g := ends[0].gateway; g != nil {
		vrf, knownVRF = routingVRF(g.VRF), true
	}
	for _, e := range ends[1:] {
		if vlan != e.port.VLAN {
			vlan = 0
		}
		if e.gateway == nil || routingVRF(e.gateway.VRF) != vrf {
			knownVRF = false
		}
	}
	return vlan, vrf, knownVRF
}

func separateNetworks(from, to []endpoint) bool {
	a, aVRF, aKnown := commonNetwork(from)
	b, bVRF, bKnown := commonNetwork(to)
	return a != 0 && b != 0 && a != b || aKnown && bKnown && aVRF != bVRF
}

// Separate reused VLAN tags when the observed gateway interface for each end
// has a subnet for that endpoint and none contains the other endpoint.
func (t *Tracer) differentPrefixes(a, b []endpoint, from, to locate.Location) bool {
	if !from.IP.IsValid() || !to.IP.IsValid() || from.IP.BitLen() != to.IP.BitLen() {
		return false
	}
	disjoint := func(ends []endpoint, local, remote netip.Addr) bool {
		for _, e := range ends {
			if e.gateway == nil {
				return false
			}
			d := t.l.Device(e.gateway.Mgmt)
			if d == nil {
				return false
			}
			i := d.Interfaces.Get(e.gateway.Interface)
			if i == nil {
				return false
			}
			known := false
			for _, a := range i.Addresses {
				if a.Prefix.Contains(local) {
					if a.Prefix.Contains(remote) {
						return false
					}
					known = true
				}
			}
			if !known {
				return false
			}
		}
		return true
	}
	return disjoint(a, from.IP, to.IP) && disjoint(b, to.IP, from.IP)
}

func (t *Tracer) branches(ends []endpoint, source, routed bool) []Branch {
	branches := make([]Branch, 0, len(ends))
	for _, e := range ends {
		b := Branch{Access: e.port}
		h := Hop{Device: e.device, Name: e.device.Name(), VLAN: e.port.VLAN}
		if source {
			h.In = e.port.Interface
		} else {
			h.Out = e.port.Interface
		}
		b.Hops = []Hop{h}
		if routed {
			b.Gateway = e.gateway
			t.walkToGateway(&b, e, source)
		}
		branches = append(branches, b)
	}
	return branches
}

func (t *Tracer) walkToGateway(b *Branch, e endpoint, source bool) {
	if b.Gateway == nil {
		b.Reason = "缺少可唯一关联此接入口的网关"
		return
	}
	gw := t.l.Device(b.Gateway.Mgmt)
	if gw == nil {
		b.Reason = "网关设备不在台账中"
		return
	}
	a, aPort, z, zPort := e.device, e.port.Interface, gw, b.Gateway.Interface
	if !source {
		a, aPort, z, zPort = z, zPort, a, aPort
	}
	hops, ok := t.walk(a, aPort, z, zPort, e.port.VLAN)
	if !ok {
		b.Reason = fmt.Sprintf("VLAN %d 缺少连接接入口与网关 %s 的已确认链路", e.port.VLAN, gw.Name())
		return
	}
	if source {
		hops[len(hops)-1].Routed = true
	} else {
		hops[0].Routed = true
	}
	b.Hops = hops
}

func joinGateway(r *Result) {
	a, b := r.FromBranches[0], r.ToBranches[0]
	switch {
	case a.Reason != "" || b.Reason != "":
		r.Reason = "接入口到网关的路径证据不完整"
	case len(r.From.Gateways) > 1 || len(r.To.Gateways) > 1:
		r.Reason = "存在多个网关，实际使用的三层转发路径待核实"
	case a.Gateway.Mgmt != b.Gateway.Mgmt:
		r.Reason = "缺少两端网关及中间设备在相应 VRF 中到目的前缀的运行转发表"
	case routingVRF(a.Gateway.VRF) != routingVRF(b.Gateway.VRF):
		r.Reason = "缺少网关上两个 VRF 之间到目的前缀的运行转发证据"
	default:
		up, down := a.Hops, b.Hops
		ingress := up[len(up)-1]
		down[0].In, down[0].Unchecked = ingress.In, ingress.Unchecked
		if ingress.VLAN != down[0].VLAN {
			down[0].InVLAN = ingress.VLAN
		}
		r.Hops = slices.Concat(up[:len(up)-1], down)
		r.FromBranches, r.ToBranches = nil, nil
		r.Status, r.GatewayUnchecked = Found, true
	}
}
