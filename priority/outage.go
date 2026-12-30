package priority

import (
	"fmt"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// A configured member can be physically up but not selected. Unknown states
// and conflicting logical/physical reports must not prove a total loss.
type bundle struct {
	name            string
	members, active int
	known, lost     bool
	group           string
}

type bundleIndex map[string]*bundle

func (e *Engine) indexBundles(d *swtele.Device) bundleIndex {
	if !complete(e.opts.Current, d, swtele.DimAggregates, swtele.DimInterfaces) ||
		!observedPair(topology.Window{}, e.opts.MaxSkew, d.CollectedAt(swtele.DimAggregates), d.CollectedAt(swtele.DimInterfaces)) {
		return nil
	}
	idx := make(bundleIndex, len(d.Aggregates))
	for _, a := range d.Aggregates {
		key := swtele.InterfaceKey(a.Name)
		b := &bundle{name: a.Name, known: key != ""}
		if prior := idx[key]; prior != nil {
			prior.known, b.known = false, false
		}
		idx[key] = b
		for _, m := range a.Members {
			k := swtele.InterfaceKey(m.Port)
			if prior := idx[k]; prior != nil {
				prior.known, b.known = false, false
				continue
			}
			idx[k] = b
			b.countMember(d.Interfaces.Get(m.Port), m, key)
		}
	}
	// Interfaces can also report membership independently of the aggregate
	// table. An omitted member makes both loss and recovery inconclusive.
	for _, i := range d.Interfaces.All() {
		if i.Aggregate == "" {
			continue
		}
		if b := idx[swtele.InterfaceKey(i.Aggregate)]; b != nil && idx[i.Key()] != b {
			b.known = false
		}
	}
	for _, a := range d.Aggregates {
		key := swtele.InterfaceKey(a.Name)
		b := idx[key]
		logical := d.Interfaces.Get(a.Name)
		b.known = b.known && b.members > 0 && !disabled(logical)
		b.lost = b.known && b.active == 0 && (logical == nil || !logical.Up())
		if b.lost {
			b.group = string(evidence.NewHasher("swtele/priority/lag/v1").String("device", swtele.ObservationKey(d.Identity)).String("port", key).Sum())
		}
	}
	return idx
}

// ActiveMembers reports verified selected, operational member counts keyed by
// aggregate interface key. A missing entry is inconclusive, distinct from zero.
func ActiveMembers(d *swtele.Device, current *ledger.Round, maxSkew time.Duration) map[string]int {
	e := Engine{opts: Options{Current: current, MaxSkew: maxSkew}}
	bundles := e.indexBundles(d)
	counts := make(map[string]int, len(d.Aggregates))
	for _, a := range d.Aggregates {
		key := swtele.InterfaceKey(a.Name)
		b := bundles[key]
		if b == nil || !b.known {
			continue
		}
		logical := d.Interfaces.Get(a.Name)
		if logical == nil || b.lost && down(logical) || b.active > 0 && logical.Up() {
			counts[key] = b.active
		}
	}
	return counts
}

// Disabled members do not count toward capacity, but selection of a
// disabled member contradicts the interface observation.
func (b *bundle) countMember(i *swtele.Interface, m swtele.AggMember, key string) {
	active, known := m.Operational(i, key)
	if !known {
		b.known = false
	}
	if disabled(i) {
		return
	}
	if known && active {
		b.active++
	}
	b.members++
}

func disabled(i *swtele.Interface) bool {
	return i != nil && (i.Admin == swtele.StateDown || i.DownCause == swtele.CauseAdmin)
}

func down(i *swtele.Interface) bool {
	return i != nil && i.Admin == swtele.StateUp && i.Oper == swtele.StateDown && !disabled(i)
}

func (e *Engine) bundleMap(d *swtele.Device) bundleIndex {
	if b, ok := e.bundles[d]; ok || len(d.Aggregates) == 0 {
		return b
	}
	return e.indexBundles(d)
}

func outage(d *swtele.Device, port string, rule assess.RuleID, title, detail string) assess.Finding {
	return assess.Finding{
		Rule: rule, Category: assess.CategoryRuntime, Severity: assess.SeverityHigh,
		Subject: assess.NewSubject("device", d.Name()).Child("interface", port),
		Title:   title, Detail: detail, Fields: []evidence.Field{{Key: "mgmt", Value: d.Identity.Mgmt.String()}},
	}
}

// previousInterfaces accepts a prior observation only when the inventory
// generation matches and both readings have distinct acquisition times.
func (e *Engine) previousInterfaces(d *swtele.Device) *swtele.Device {
	if e.opts.Prior == nil {
		return nil
	}
	prior := e.opts.Prior.ByMgmt(d.Identity.Mgmt)
	if !complete(e.opts.Previous, prior, swtele.DimInterfaces) || d.SampleInterval(prior, swtele.DimInterfaces) == 0 {
		return nil
	}
	return prior
}

func wasUp(prior *swtele.Device, i *swtele.Interface) bool {
	if prior == nil || i.Kind != swtele.KindPhysical {
		return false
	}
	old := prior.Interfaces.Get(i.Name)
	return old != nil && old.Kind == i.Kind && old.Admin == swtele.StateUp && old.Up() && !disabled(old)
}

// Findings detects important outages and observed UP to DOWN transitions.
// An idle jack without a preceding UP or a known purpose stays quiet.
func (e *Engine) Findings(d *swtele.Device) []assess.Finding {
	if !complete(e.opts.Current, d, swtele.DimInterfaces) {
		return nil
	}
	var out []assess.Finding
	bundles := e.bundleMap(d)
	prior := e.previousInterfaces(d)
	for _, a := range d.Aggregates {
		if b := bundles[swtele.InterfaceKey(a.Name)]; b != nil && b.lost {
			out = append(out, outage(d, a.Name, AggregateDown, "聚合无可用成员", fmt.Sprintf("可用成员 0/%d", b.members)))
		}
	}
	for _, i := range d.Interfaces.All() {
		if !down(i) || i.Kind != swtele.KindPhysical && i.Kind != swtele.KindAggregate {
			continue
		}
		key := i.Key()
		b := bundles[key]
		if b != nil && b.lost && i.Kind == swtele.KindAggregate {
			continue
		}
		port := e.port(d, i.Name, key)
		transition := !port.infra && b == nil && !e.policy.importantPort(d, key)
		if transition && !wasUp(prior, i) {
			continue
		}
		f := outage(d, i.Name, LinkDown, "运行链路中断", "管理状态 UP，运行状态 DOWN")
		if transition {
			f.Detail = "相邻两次采样均为管理 UP，运行状态由 UP 变为 DOWN"
			if port.edge {
				f.Fields = append(f.Fields, evidence.Field{Key: "criterion", Value: string(swtele.ModeAccess)})
			}
		}
		if b != nil && key != swtele.InterfaceKey(b.name) {
			f.Fields = append(f.Fields, evidence.Field{Key: "aggregate", Value: b.name})
		}
		out = append(out, f)
	}
	return out
}

// Recovered confirms a healthy observation of the same outage target. The
// caller must also check device identity and distinct sample times.
func (e *Engine) Recovered(d *swtele.Device, f assess.Finding) bool {
	if !complete(e.opts.Current, d, swtele.DimInterfaces) || d.CollectedAt(swtele.DimInterfaces).IsZero() {
		return false
	}
	name := portName(f)
	i := d.Interfaces.Get(name)
	switch f.Rule {
	case LinkDown:
		return i != nil && i.Up() && i.Admin == swtele.StateUp && !disabled(i)
	case AggregateDown:
		b := e.bundleMap(d)[swtele.InterfaceKey(name)]
		if b == nil || !b.known || b.active == 0 || i != nil && (!i.Up() || i.Protocol == swtele.StateDown) || d.CollectedAt(swtele.DimAggregates).IsZero() {
			return false
		}
		a := d.Aggregate(name)
		if a == nil {
			return false
		}
		// A selected member alone does not establish that the group can
		// forward. Do not close an outage on a failed LACP exchange.
		forwarding := 0
		for _, m := range a.Members {
			if !m.Selected || m.LACPAbnormal() || a.Mode == swtele.AggLACP && (m.Flags == "" || m.PartnerFlags == "") {
				continue
			}
			if member := d.Interfaces.Get(m.Port); member != nil && member.Protocol != swtele.StateDown {
				forwarding++
			}
		}
		return forwarding >= max(1, a.MinLinks.Or(1))
	default:
		return false
	}
}

// Only the same known unselected member that accounts for the aggregate
// outage is a symptom. A separate LACP alarm still has its own cause.
func (e *Engine) memberGroup(d *swtele.Device, key string, f assess.Finding) string {
	b := e.bundleMap(d)[key]
	i := d.Interfaces.Get(key)
	if b == nil || !b.lost || i == nil || i.Kind != swtele.KindPhysical || !i.Up() || disabled(i) {
		return ""
	}
	for _, field := range f.Fields {
		if field.Key == "aggregate" && swtele.InterfaceKey(field.Value) == swtele.InterfaceKey(b.name) {
			return b.group
		}
	}
	return ""
}
