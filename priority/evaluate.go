package priority

import (
	"fmt"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

func portName(f assess.Finding) string {
	for _, part := range f.Subject.Parts() {
		if part.Kind == "interface" {
			return part.Key
		}
	}
	return ""
}

type portRole struct {
	link        adjacency
	infra, edge bool
}

func (e *Engine) port(d *swtele.Device, name, key string) portRole {
	link := e.links[endpoint{d.Identity.Mgmt, key}]
	if link.local != nil && link.local.SameObservation(d.Identity) {
		return portRole{link: link, infra: true}
	}
	if e.graph != nil {
		role := e.graph.Role(d, name)
		if role == topology.RoleInfra && complete(e.opts.Current, d, swtele.DimNeighbors) ||
			role == topology.RoleStack && complete(e.opts.Current, d, swtele.DimStack) {
			return portRole{infra: true}
		}
	}
	if i := d.Interfaces.Get(name); i != nil && complete(e.opts.Current, d, swtele.DimInterfaces) {
		if i.Aggregate != "" || i.Kind == swtele.KindAggregate {
			return portRole{infra: true}
		}
		return portRole{edge: i.Switching != nil && i.Switching.Mode == swtele.ModeAccess}
	}
	return portRole{}
}

func base(severity assess.Severity) Level {
	switch severity {
	case assess.SeverityCritical:
		return P0
	case assess.SeverityHigh:
		return P1
	case assess.SeverityMedium:
		return P2
	case assess.SeverityLow:
		return P3
	case assess.SeverityInfo, assess.SeverityUnset:
		return P4
	}
	return P4
}

// Evaluate ranks a finding without mutating the source rule or its severity.
func (e *Engine) Evaluate(d *swtele.Device, f assess.Finding) Result {
	name := portName(f)
	key := swtele.InterfaceKey(name)
	var p portRole
	if name != "" {
		p = e.port(d, name, key)
	}
	importance, reason := e.policy.importance(d, key, p.infra)
	r := Result{Priority: base(f.Severity), Importance: importance, Port: name, Reasons: []string{reason}}
	if p.link.historical {
		r.Reasons = append(r.Reasons, "此前双向互联，邻居采样于 "+p.link.at.UTC().Format(time.RFC3339))
	}
	if f.Rule == LinkDown || f.Rule == AggregateDown {
		return e.outagePriority(d, key, p, f, r)
	}
	if f.Rule == "stack.mad_status" && complete(e.opts.Current, d, swtele.DimMAD) &&
		d.Stack != nil && d.Stack.MAD != nil && d.Stack.MAD.Recovering {
		r.Priority, r.Critical, r.Impact = P0, true, "堆叠多主恢复，需立即核实"
		return r
	}
	if f.Severity == assess.SeverityCritical {
		r.Critical = true
		return r
	}
	if f.Rule == "flap.logged" || f.Rule == "flap.recent" || f.Rule == "flap.resets" {
		e.flapPriority(d, key, p, f, &r)
	} else if f.Rule == "lag.member_unselected" || f.Rule == "lag.lacp_state" {
		r.Priority, r.Impact = P1, "聚合成员异常，需核实剩余可用链路"
		if f.Rule == "lag.member_unselected" {
			r.Group = e.memberGroup(d, key, f)
		}
	} else if importance == low && r.Priority < P2 {
		r.Priority = P2
	} else if r.Priority == P2 && f.Category == assess.CategoryRuntime &&
		(p.infra || !p.edge && importance == critical || e.policy.importantPort(d, key)) {
		r.Priority = P1
		r.Reasons = append(r.Reasons, "关键设备、互联或重要业务端口运行异常")
	}
	return r
}

func (e *Engine) flapPriority(d *swtele.Device, key string, p portRole, f assess.Finding, r *Result) {
	switch {
	case complete(e.opts.Current, d, swtele.DimInterfaces) && disabled(d.Interfaces.Get(r.Port)):
		r.Priority, r.Impact = P4, "接口已管理关闭"
	case p.infra || e.policy.importantPort(d, key):
		r.Priority, r.Impact = P1, "互联或重要业务端口发生状态变化"
	case p.edge:
		r.Priority, r.Impact = P3, "普通接入口反复变化，核实终端及接入介质"
		if f.Rule == "flap.recent" {
			r.Priority, r.Impact = P4, "普通接入口状态变化"
		}
	case r.Importance == low:
		r.Priority = P3
	case r.Importance == critical || r.Importance == high:
		r.Priority, r.Impact = P1, "关键设备端口变化，用途待确认"
	case tier(d) == 1:
		r.Priority, r.Impact = P2, "接入设备端口变化，用途待确认"
	default:
		r.Reasons = append(r.Reasons, "端口用途待确认")
	}
}

func (e *Engine) transitionPriority(d *swtele.Device, p portRole, r Result) Result {
	r.Impact = "接口运行状态由 UP 变为 DOWN，业务影响待核实"
	r.Reasons = append(r.Reasons, "相邻两次有效接口采样均为管理 UP")
	switch {
	case p.edge, r.Importance == low:
		r.Priority = P3
	case r.Importance == critical || r.Importance == high:
		r.Priority = P1
	case tier(d) == 1:
		r.Priority = P3
	default:
		r.Priority = P2
	}
	return r
}

func (e *Engine) outagePriority(d *swtele.Device, key string, p portRole, f assess.Finding, r Result) Result {
	b := e.bundleMap(d)[key]
	if f.Rule == AggregateDown {
		if b != nil && b.lost {
			r.Priority, r.Critical, r.Group, r.Primary = P0, true, b.group, true
			r.Impact = fmt.Sprintf("聚合可用成员 0/%d", b.members)
		}
		return r
	}
	r.Priority, r.Impact = P1, "重要链路中断，业务影响待验证"
	if b != nil {
		if b.known {
			r.Impact = fmt.Sprintf("聚合可用成员 %d/%d", b.active, b.members)
			r.Group = b.group
		} else {
			r.Impact = "聚合成员中断，剩余冗余待确认"
		}
		return r
	}
	link := p.link
	i := d.Interfaces.Get(r.Port)
	if !complete(e.opts.Current, d, swtele.DimInterfaces) || !down(i) {
		return r
	}
	if !p.infra && !e.policy.importantPort(d, key) && wasUp(e.previousInterfaces(d), i) {
		return e.transitionPriority(d, p, r)
	}
	if link.local == nil {
		return r
	}
	r.Group = e.cableGroup(link, key)
	r.Primary = r.Group != ""
	if e.opts.Restricted {
		r.Reasons = append(r.Reasons, "仅有局部拓扑，冗余待确认")
		return r
	}
	u := e.uplinks[d.Identity.Mgmt]
	if !isUplink(d, link.remote) || u.total == 0 || u.down != u.total {
		return r
	}
	if !complete(e.opts.Current, d, swtele.DimNeighbors) || !u.previous.Within(e.opts.MaxSkew) ||
		!observedPair(u.current, e.opts.MaxSkew, d.CollectedAt(swtele.DimInterfaces), d.CollectedAt(swtele.DimNeighbors)) {
		r.Reasons = append(r.Reasons, "本轮缺少同期邻居证据，冗余待确认")
		return r
	}
	r.Priority, r.Critical = P0, true
	r.Impact = "唯一观测上联中断，业务可达性待验证"
	if tier(d) == 3 {
		r.Impact = "唯一观测核心互联中断，业务可达性待验证"
	}
	if u.total > 1 {
		r.Impact = fmt.Sprintf("已观测的 %d 条上联均中断，业务可达性待验证", u.total)
	}
	return r
}
