package locate

import (
	"time"

	"github.com/gatework/swtele"
)

// A learned MAC can outlive the member or bundle that learned it. Keep
// contradictory entries for investigation, including in downstream walks.
func aggregateConflict(d *swtele.Device, port string) string {
	if len(d.Aggregates) == 0 {
		return ""
	}
	i := d.Interfaces.Get(port)
	name := port
	member := i != nil && i.Aggregate != ""
	if member {
		name = i.Aggregate
	} else if i != nil && i.Kind == swtele.KindPhysical {
		return ""
	}
	a := d.Aggregate(name)
	if a == nil {
		return ""
	}
	switch {
	case a.ForwardingDown():
		return "聚合表显示组已停用或未达到最小成员数，请核实当前学习位置"
	case a.Routed():
		return "该聚合口为三层接口，请核实二层 MAC 表的学习位置"
	}
	if member {
		for _, m := range a.Members {
			if swtele.InterfaceKey(m.Port) != i.Key() {
				continue
			}
			if !m.Selected {
				return "聚合成员未选中，请核实当前学习位置"
			}
			if m.LACPAbnormal() {
				return "聚合成员的 LACP 未同步或收发未就绪，请核实当前学习位置"
			}
		}
	}
	if d.Coverage.Complete(swtele.DimAggregates) && len(a.Members) > 0 && belowMinimum(a) {
		return "聚合口可用成员数不足，请核实成员选中和 LACP 状态"
	}
	return ""
}

// Only exclude explicit contradictions. A missing partner report does not
// establish that a selected member is down.
func belowMinimum(a *swtele.Aggregate) bool {
	needed := max(1, a.MinLinks.Or(1))
	seen := map[string]bool{}
	for _, m := range a.Members {
		if m.Selected && !m.LACPAbnormal() && m.Port != "" {
			seen[swtele.InterfaceKey(m.Port)] = true
			if len(seen) >= needed {
				return false
			}
		}
	}
	return true
}

// Two reciprocal member links can name different ports on one switch.
// This establishes transit, never a unique cable or working redundancy.
func (x *Locator) bundlePeer(d *swtele.Device, p Port) *swtele.Device {
	if !d.Coverage.Complete(swtele.DimAggregates) || d.Aggregate(p.Interface) == nil {
		return nil
	}
	var remote *swtele.Device
	seen := map[string]bool{}
	for link := range x.g.LinksOn(d, p.Interface) {
		key := swtele.InterfaceKey(link.A.Port)
		if !link.ConfirmedWith() || seen[key] || remote != nil && remote != link.B.Device {
			return nil
		}
		remote, seen[key] = link.B.Device, true
	}
	if remote == nil || len(seen) < 2 {
		return nil
	}
	if skew := x.options.MaxSkew; skew > 0 {
		var window observationWindow
		for _, at := range []time.Time{p.ObservedAt, d.CollectedAt(swtele.DimAggregates), d.CollectedAt(swtele.DimNeighbors), remote.CollectedAt(swtele.DimNeighbors)} {
			var ok bool
			if window, ok = window.Add(at, skew); !ok {
				return nil
			}
		}
	}
	return remote
}
