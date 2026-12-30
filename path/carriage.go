package path

import (
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// LinkCarriage reports "allowed", "blocked" or "unknown" for VLAN traffic
// from a to b. It evaluates local port facts, not adjacency, coverage, sample
// time, reverse traffic, or the availability of a standby path after a failure.
func LinkCarriage(a, b topology.End, vlan int) string {
	out := assessPort(a, vlan)
	in := assessPort(b, vlan)
	if out.state == "blocked" || in.state == "blocked" {
		return "blocked"
	}
	tag := tagCarriage(out.sw, in.sw, vlan)
	if tag == "blocked" {
		return tag
	}
	if out.state != "allowed" || in.state != "allowed" {
		return "unknown"
	}
	return tag
}

// A receiving switch classifies untagged ingress by its PVID, not by its
// untagged egress set. Different native VLANs do not preclude a tagged VLAN.
func tagCarriage(out, in *swtele.Switchport, vlan int) string {
	if out == nil || in == nil || vlan < 1 || vlan > 4094 {
		return "unknown"
	}
	var untagged bool
	switch {
	case out.Mode == swtele.ModeAccess:
		untagged = true
	case out.Untagged != nil:
		untagged = out.Untagged.Contains(vlan)
	case out.Mode == swtele.ModeTrunk && out.PVID.OK:
		untagged = out.PVID.V == vlan
	default:
		return "unknown"
	}
	if untagged {
		if !in.PVID.OK {
			return "unknown"
		}
		if in.PVID.V != vlan {
			return "blocked"
		}
	} else if in.Mode == swtele.ModeAccess {
		// Acceptance of tagged frames on an access port is platform specific.
		return "unknown"
	}
	return "allowed"
}

type portAssessment struct {
	sw            *swtele.Switchport
	state, reason string
}

func (a *portAssessment) record(state, reason string) {
	if a.state == "allowed" || a.state == "unknown" && state == "blocked" {
		a.state, a.reason = state, reason
	}
}

// An explicit failure takes precedence over a missing observation elsewhere.
func assessPort(end topology.End, vlan int) portAssessment {
	a := portAssessment{state: "allowed"}
	d := end.Device
	if d == nil || end.Port == "" {
		a.record("unknown", "缺少端口观测")
		return a
	}
	if end.Ambiguous || end.Unobserved {
		a.record("unknown", "端口邻接待核实")
	}
	i := d.Interfaces.Get(end.Port)
	logical := end.Port
	a.oper(i)
	if i != nil && i.Aggregate != "" {
		logical = i.Aggregate
		a.member(d, i)
		i = d.Interfaces.Get(logical)
		a.oper(i)
	} else if i != nil && (i.Kind == swtele.KindAggregate || d.Aggregate(logical) != nil) {
		a.logicalGroup(d, logical)
	}
	if i != nil {
		a.sw = i.Switching
	}
	a.membership(vlan)
	a.spanningTree(&d.L2.STP, end.Port, logical)
	return a
}

func (a *portAssessment) oper(i *swtele.Interface) {
	switch {
	case i == nil:
		a.record("unknown", "缺少端口或聚合接口观测")
	case portDown(i):
		a.record("blocked", "端口已停用或未连通")
	case !i.Up():
		a.record("unknown", "端口运行状态待核实")
	}
}

func (a *portAssessment) membership(vlan int) {
	sw := a.sw
	switch {
	case sw == nil || vlan < 1 || vlan > 4094:
		a.record("unknown", "缺少有效的 VLAN 或端口模式")
	case sw.Mode == swtele.ModeRouted:
		a.record("blocked", "三层端口不承载二层 VLAN")
	case sw.Allowed != nil && !sw.Allowed.Contains(vlan):
		a.record("blocked", "端口未放行此 VLAN")
	case sw.Mode == swtele.ModeAccess:
		if !sw.PVID.OK {
			a.record("unknown", "缺少接入口 PVID")
		} else if sw.PVID.V != vlan {
			a.record("blocked", "接入口 PVID 与此 VLAN 不一致")
		}
	case sw.Mode != swtele.ModeTrunk && sw.Mode != swtele.ModeHybrid || sw.Allowed == nil:
		a.record("unknown", "端口模式或 VLAN 放行范围待核实")
	}
}

func (a *portAssessment) member(d *swtele.Device, i *swtele.Interface) {
	group, selected, known := memberStatus(d, i)
	switch {
	case !known:
		a.record("unknown", "聚合成员选中状态待核实")
		return
	case !selected:
		a.record("blocked", "聚合成员未选中")
		return
	}
	for _, member := range group.Members {
		if swtele.InterfaceKey(member.Port) != i.Key() {
			continue
		}
		if group.Mode == swtele.AggLACP && (member.Flags == "" || member.PartnerFlags == "") {
			a.record("unknown", "LACP 收发状态待核实")
		}
		if member.LACPAbnormal() {
			a.record("blocked", "LACP 未同步或收发未就绪")
		}
	}
	if group.MinLinks.OK && len(group.Selected()) < group.MinLinks.V {
		a.record("blocked", "选中成员不足最小活动成员数")
	}
}

// Some platforms advertise the logical interface instead of a member.
// A selected count alone cannot establish that a usable physical port exists.
func (a *portAssessment) logicalGroup(d *swtele.Device, name string) {
	group := d.Aggregate(name)
	if group == nil || len(group.Members) == 0 {
		a.record("unknown", "缺少聚合成员观测")
		return
	}
	eligible, uncertain := 0, false
	seen := map[string]bool{}
	for _, m := range group.Members {
		key := swtele.InterfaceKey(m.Port)
		if seen[key] {
			a.record("unknown", "聚合成员重复")
			return
		}
		seen[key] = true
		if !m.Selected || m.LACPAbnormal() {
			continue
		}
		i := d.Interfaces.Get(m.Port)
		if i == nil || i.Oper == swtele.StateUnknown || swtele.InterfaceKey(i.Aggregate) != swtele.InterfaceKey(name) ||
			group.Mode == swtele.AggLACP && (m.Flags == "" || m.PartnerFlags == "") {
			uncertain = true
		} else if !portDown(i) {
			eligible++
		}
	}
	if eligible < max(1, group.MinLinks.Or(1)) {
		if uncertain {
			a.record("unknown", "聚合成员收发状态待核实")
		} else {
			a.record("blocked", "活动聚合成员不足")
		}
	}
}

func (a *portAssessment) spanningTree(stp *swtele.STP, port, logical string) {
	port, logical = swtele.InterfaceKey(port), swtele.InterfaceKey(logical)
	mode := strings.ToLower(strings.TrimSpace(stp.Mode))
	single := mode == "stp" || mode == "rstp"
	checked := !stp.Enabled.Or(true)
	for _, p := range stp.Ports {
		key := swtele.InterfaceKey(p.Port)
		if key != port && key != logical {
			continue
		}
		if p.Down {
			a.record("blocked", "生成树保护已关闭端口")
			return
		}
		// The model has no VLAN-to-instance mapping. An MST or PVST row
		// may be for another VLAN, including when it says discarding.
		if !single || key != logical {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(p.State)) {
		case "blocking", "discarding", "blocked", "learning", "listening", "disabled":
			a.record("blocked", "生成树未转发")
			return
		case "forwarding":
			checked = true
		}
	}
	if !checked {
		a.record("unknown", "缺少此 VLAN 对应的生成树转发状态")
	}
}
