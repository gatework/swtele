package check

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// Comparable reports whether the object and any baseline required by a rule
// were observed. The caller also checks the engine outcome for this rule.
func (t *Target) Comparable(f assess.Finding) bool {
	if peer := findingValue(f, "peer_mgmt"); peer != "" {
		return t.comparableLink(f, peer)
	}
	if len(f.Subject.Parts()) == 0 {
		return false
	}
	switch f.Rule {
	case "link.half_duplex":
		i := t.Device.Interfaces.Get(f.Subject.Key())
		return i != nil && i.Kind == swtele.KindPhysical && i.Up() && i.Duplex != swtele.DuplexUnknown
	case "flap.recent":
		if criterion := findingValue(f, "criterion"); criterion != "all_ports" {
			if role := t.flapRole(f.Subject.Key()); role == "" || criterion != "" && role != criterion {
				return false
			}
		}
		i := t.Device.Interfaces.Get(f.Subject.Key())
		return i != nil && i.Kind == swtele.KindPhysical && (i.Flap.Never || i.Flap.Since.OK && i.Flap.Since.V >= 0)
	case "flap.logged":
		return t.Device.Interfaces.Get(f.Subject.Key()) != nil
	case "counters.error_history":
		i := t.Device.Interfaces.Get(f.Subject.Key())
		return i != nil && i.Kind == swtele.KindPhysical && i.Counters.InboundErrors().OK
	case "capacity.utilization":
		i := t.Device.Interfaces.Get(f.Subject.Key())
		if i == nil {
			return false
		}
		load := i.Utilization(nil)
		return slices.ContainsFunc(f.Fields, func(field evidence.Field) bool {
			return field.Key == "direction" && (field.Value == "入" && load.In.OK || field.Value == "出" && load.Out.OK)
		})
	case "counters.error_growth", "counters.discard_growth", "flap.resets":
		return t.comparableCounters(f)
	case "stack.member_lost":
		// A second depleted sample is not a recovery. At least one end
		// of this interval must actually have the original member count.
		before, err := strconv.Atoi(findingValue(f, "previous_members"))
		return err == nil && before > 0 && t.Prev != nil && t.Prev.Coverage.Complete(swtele.DimStack) &&
			t.Device.SampleInterval(t.Prev, swtele.DimStack) > 0 && max(members(t.Prev), members(t.Device)) >= before
	case "optics.rx_power", "optics.rx_margin", "optics.module", "optics.lane_imbalance":
		return t.measuredOptics(f)
	case "optics.swapped":
		i, p := t.Device.Interfaces.Get(f.Subject.Key()), prevInterface(t, f.Subject.Key())
		return t.Prev != nil && t.Prev.Coverage.Complete(swtele.DimOpticsInv) && t.Device.SampleInterval(t.Prev, swtele.DimOpticsInv) > 0 &&
			i != nil && p != nil && i.Optics != nil && p.Optics != nil && i.Optics.Inventory.Serial != "" && p.Optics.Inventory.Serial != ""
	case "routing.peer_down", "routing.peer_lost", "routing.peer_recent":
		return t.comparablePeer(f)
	case "health.cpu", "health.memory", "health.temperature", "health.fan_power":
		return t.comparableHealth(f)
	case "stack.link", "stack.mad_disabled", "stack.mad_status":
		return t.comparableStack(f)
	case "lag.member_unselected", "lag.lacp_state", "lag.single_member", "lag.same_member", "lag.active_same_member":
		return t.comparableAggregate(f)
	case "stp.down_port":
		return slices.ContainsFunc(t.Device.L2.STP.Ports, func(p swtele.STPPort) bool {
			return swtele.InterfaceKey(p.Port) == swtele.InterfaceKey(f.Subject.Key()) && (p.Down || p.State != "")
		})
	default:
		return t.comparableConfig(f)
	}
}

// ComparisonDimensions adds the role evidence used by a specific finding
// to the rule's unconditional inputs. The catalog slice remains immutable.
func ComparisonDimensions(f assess.Finding, required []evidence.Dimension) []evidence.Dimension {
	if f.Rule == "flap.recent" {
		if dim := flapDimension(findingValue(f, "criterion")); dim != "" {
			return append(slices.Clone(required), dim)
		}
	}
	return required
}

func findingValue(f assess.Finding, key string) string {
	for _, field := range f.Fields {
		if field.Key == key {
			return field.Value
		}
	}
	return ""
}

func (t *Target) measuredOptics(f assess.Finding) bool {
	p := t.Device.Interfaces.Get(f.Subject.Key())
	if p == nil || p.Kind != swtele.KindPhysical || !p.Up() || p.Optics == nil || !p.Optics.Present || p.Optics.DOM == swtele.DOMUnsupported {
		return false
	}
	x := p.Optics
	if f.Rule == "optics.module" {
		return measuredComponent(x, findingValue(f, "component"))
	}
	if f.Rule == "optics.lane_imbalance" {
		for idx := range strings.SplitSeq(findingValue(f, "lanes"), ",") {
			if !slices.ContainsFunc(x.Lanes, func(l swtele.Lane) bool { return strconv.Itoa(l.Index) == idx && l.RxPower.Value.OK }) {
				return false
			}
		}
		return true
	}
	for _, lane := range x.Lanes {
		if strconv.Itoa(lane.Index) != findingValue(f, "lane") {
			continue
		}
		r := lane.RxPower
		if f.Rule == "optics.rx_margin" {
			return r.Value.OK && (r.Th.LowWarn.OK || r.Th.LowAlarm.OK)
		}
		switch findingValue(f, "criterion") {
		case "no_light":
			return r.Value.OK
		case "high":
			return r.Value.OK && (r.Th.HighWarn.OK || r.Th.HighAlarm.OK)
		default:
			return r.Value.OK && (r.Th.LowWarn.OK || r.Th.LowAlarm.OK)
		}
	}
	return false
}

func measuredComponent(x *swtele.Transceiver, component string) bool {
	switch component {
	case "模块温度":
		return x.Temp.Value.OK && !x.Temp.Th.IsZero()
	case "供电电压":
		return x.Voltage.Value.OK && !x.Voltage.Th.IsZero()
	}
	for _, lane := range x.Lanes {
		if component == fmt.Sprintf("通道 %d 偏置电流", lane.Index) {
			return lane.Bias.Value.OK && !lane.Bias.Th.IsZero()
		}
		if component == fmt.Sprintf("通道 %d 发光功率", lane.Index) {
			return lane.TxPower.Value.OK && !lane.TxPower.Th.IsZero()
		}
	}
	return false
}

func (t *Target) comparableLink(f assess.Finding, mgmt string) bool {
	addr, err := netip.ParseAddr(mgmt)
	if err != nil || t.Graph == nil {
		return false
	}
	local, remote := swtele.InterfaceKey(f.Subject.Key()), swtele.InterfaceKey(findingValue(f, "peer_port"))
	for l := range t.Graph.LinksOn(t.Device, f.Subject.Key()) {
		peer := l.B.Device
		if peer == nil || peer.Identity.Mgmt != addr {
			continue
		}
		if f.Rule == "link.one_way" {
			if swtele.InterfaceKey(l.A.Port) == local && swtele.InterfaceKey(l.B.Port) == remote &&
				(l.State == topology.Confirmed || l.State == topology.OneWay && l.Neighbor.LocalPort != "") && t.observedLink(l) {
				return true
			}
			continue
		}
		if !t.confirmed(l, swtele.DimInterfaces) {
			continue
		}
		a, b := t.Device.Interfaces.Get(l.A.Port), peer.Interfaces.Get(l.B.Port)
		if a == nil || b == nil || !a.Up() || !b.Up() {
			continue
		}
		if f.Rule == "link.allowed_vlans" {
			a, b = t.Device.SwitchingPort(a), peer.SwitchingPort(b)
		}
		if a.Key() != local || b.Key() != remote {
			continue
		}
		return t.linkMeasurements(f, l, a, b)
	}
	return false
}

func (t *Target) linkMeasurements(f assess.Finding, l topology.Link, a, b *swtele.Interface) bool {
	switch f.Rule {
	case "link.pvid_mismatch":
		return a.Aggregate == "" && a.Switching != nil && a.Switching.PVID.OK && l.Neighbor.PVID.OK
	case "link.allowed_vlans":
		return trunksObserved(a, b)
	case "optics.link_loss":
		if !t.confirmed(l, swtele.DimInterfaces, swtele.DimOptics) || !opticalSignal(a, b) {
			return false
		}
		// Older findings did not identify the budget used for this direction.
		budget := findingValue(f, "loss_budget")
		return budget == "" || budget == t.lossBudget(a, b, l.B.Device)
	case "link.mtu_mismatch":
		return a.Kind == swtele.KindPhysical && b.Kind == swtele.KindPhysical && a.MTU.OK && b.MTU.OK
	case "link.speed_mismatch":
		return negotiationObserved(f, a, b)
	}
	return false
}

func negotiationObserved(f assess.Finding, a, b *swtele.Interface) bool {
	needSpeed, needDuplex := false, false
	for _, criterion := range f.Fields {
		if criterion.Value == "true" {
			needSpeed = needSpeed || criterion.Key == "speed_mismatch"
			needDuplex = needDuplex || criterion.Key == "duplex_mismatch"
		}
	}
	if !needSpeed && !needDuplex { // Older findings did not record which values differed.
		needSpeed, needDuplex = true, true
	}
	return (!needSpeed || a.Speed.OK && b.Speed.OK) &&
		(!needDuplex || a.Duplex != swtele.DuplexUnknown && b.Duplex != swtele.DuplexUnknown)
}

func (t *Target) comparablePeer(f assess.Finding) bool {
	parts := f.Subject.Parts()
	address, err := netip.ParseAddr(f.Subject.Key())
	if err != nil {
		return false
	}
	peer := swtele.Peer{Address: address, RouterID: findingValue(f, "router_id"), Proto: swtele.Protocol(parts[len(parts)-1].Kind), VRF: findingValue(f, "vrf"), Family: findingValue(f, "family"), Process: findingValue(f, "process")}
	dim := peer.Dimension()
	if !t.complete(t.Device, dim) || !t.Device.L3.ObservedPeerTable(peer) {
		return false
	}
	key := peerKey(peer)
	matches := func(p swtele.Peer) bool { return peerKey(p) == key }
	if f.Rule == "routing.peer_lost" {
		return t.Prev != nil && t.Prev.Coverage.Complete(dim) && t.Prev.L3.ObservedPeerTable(peer) && t.Device.SampleInterval(t.Prev, dim) > 0 && (slices.ContainsFunc(t.Device.L3.Peers, matches) || slices.ContainsFunc(t.Prev.L3.Peers, matches))
	}
	for _, p := range t.Device.L3.Peers {
		if !matches(p) {
			continue
		}
		if f.Rule == "routing.peer_recent" {
			return p.Established && p.Up.OK && p.Up.V >= 0
		}
		return p.State != ""
	}
	return false
}

func (t *Target) comparableConfig(f assess.Finding) bool {
	c := t.Device.Config
	if c == nil {
		return false
	}
	switch f.Rule {
	case "config.stale":
		return !c.At.IsZero()
	case "stp.disabled":
		return c.STPEnabled.OK
	case "stp.edge_unguarded":
		if c.BPDUProtection.Or(false) {
			return true
		}
		known := false
		index := c.PortIndex()
		for _, field := range f.Fields {
			if field.Key == "edge_port" {
				if index[swtele.InterfaceKey(field.Value)] == nil || t.Device.Interfaces.Get(field.Value) == nil {
					return false
				}
				known = true
			}
		}
		return known
	}
	for _, rule := range portDriftRules {
		if rule.id != f.Rule {
			continue
		}
		if !t.complete(t.Device, rule.dimensions()...) {
			return false
		}
		i := t.Device.Interfaces.Get(f.Subject.Key())
		fact := rule.compare(t, i, c.Port(f.Subject.Key()))
		return fact.State == swtele.ComparisonMatch || fact.State == swtele.ComparisonDrift
	}
	return false
}

func (t *Target) comparableStack(f assess.Finding) bool {
	stack := t.Device.Stack
	if stack == nil {
		return false
	}
	parts := f.Subject.Parts()
	kind, name := parts[len(parts)-1].Kind, f.Subject.Key()
	switch f.Rule {
	case "stack.mad_disabled":
		return members(t.Device) >= 2 && stack.Kind == swtele.StackIRF && stack.MAD != nil
	case "stack.mad_status":
		if stack.MAD == nil {
			return false
		}
		if kind == "member" {
			return slices.ContainsFunc(stack.MAD.Members, func(m swtele.MADMember) bool { return strconv.Itoa(m.Member) == name && m.Status != "" })
		}
		return stack.MAD.Recovering || stack.MAD.Status != ""
	}
	if members(t.Device) < 2 {
		return false
	}
	if kind == "interface" {
		return slices.ContainsFunc(stack.Links, func(l swtele.StackLink) bool {
			return swtele.InterfaceKey(l.Interface) == swtele.InterfaceKey(name) && (l.State == swtele.StateUp || l.State == swtele.StateDown)
		})
	}
	up := 0
	for _, l := range stack.Links {
		if fmt.Sprintf("%d/%d", l.Member, l.Port) != name {
			continue
		}
		if l.State == swtele.StateUp {
			up++
		} else if l.State != swtele.StateDown {
			return false
		}
	}
	return up > 0
}

func (t *Target) comparableAggregate(f assess.Finding) bool {
	name := f.Subject.Key()
	switch f.Rule {
	case "lag.single_member":
		a := t.Device.Aggregate(name)
		return a != nil && len(a.Members) > 0
	case "lag.same_member":
		_, ok := t.irfPlacement(t.Device.Aggregate(name), false)
		return ok
	case "lag.active_same_member":
		c, ok := t.irfPlacement(t.Device.Aggregate(name), true)
		return ok && len(c.configured) > 1 && len(c.active) > 0
	}
	i := t.Device.Interfaces.Get(name)
	a := t.Device.Aggregate(findingValue(f, "aggregate"))
	if a == nil || i == nil || !i.Up() {
		return false
	}
	return slices.ContainsFunc(a.Members, func(m swtele.AggMember) bool {
		return swtele.InterfaceKey(m.Port) == i.Key() && (f.Rule != "lag.lacp_state" || a.Mode == swtele.AggLACP && (m.LACPAbnormal() || m.Flags != "" && m.PartnerFlags != ""))
	})
}

// A reset, a missing counter, and replaying the same sample all yield an
// unknown delta. Every counter responsible for the finding must be comparable.
func (t *Target) comparableCounters(f assess.Finding) bool {
	i, p := t.Device.Interfaces.Get(f.Subject.Key()), prevInterface(t, f.Subject.Key())
	elapsed := t.Elapsed()
	if i == nil || p == nil || elapsed <= 0 || i.Counters.ClearedDuring(elapsed) {
		return false
	}
	known := func(a, b swtele.Opt[uint64]) bool { return swtele.CounterDelta(a, b, elapsed).Delta.OK }
	switch f.Rule {
	case "counters.discard_growth":
		return known(p.Counters.Out.Discards, i.Counters.Out.Discards)
	case "flap.resets":
		return known(p.Counters.Resets, i.Counters.Resets)
	default:
		// A legacy finding without its trigger cannot be cleared by an
		// unrelated counter, even when the interface itself is present.
		measured := false
		for _, field := range f.Fields {
			if field.Key != "counter" {
				continue
			}
			valid := false
			for _, c := range errorCounters {
				if c.name == field.Value {
					valid = known(c.get(p), c.get(i))
					break
				}
			}
			if !valid {
				return false
			}
			measured = true
		}
		return measured && i.Kind == swtele.KindPhysical
	}
}

func (t *Target) comparableHealth(f assess.Finding) bool {
	switch f.Rule {
	case "health.cpu":
		return slices.ContainsFunc(t.Device.System.CPU, func(c swtele.CPULoad) bool {
			_, ok := c.Utilization()
			return c.Unit.String() == f.Subject.Key() && ok
		})
	case "health.memory":
		return slices.ContainsFunc(t.Device.System.Memory, func(m swtele.MemoryUsage) bool {
			_, ok := m.UsedPercent()
			return m.Unit.String() == f.Subject.Key() && ok
		})
	case "health.temperature":
		return slices.ContainsFunc(t.Device.System.Sensors, func(s swtele.Sensor) bool {
			return s.Unit.String()+" "+s.Name == f.Subject.Key() && s.Value.OK && (findingValue(f, "alarm") == "true" && s.Alarm.OK || findingValue(f, "alarm") != "true" && s.Warning.OK)
		})
	case "health.fan_power":
		parts := f.Subject.Parts()
		list := t.Device.System.Fans
		if parts[len(parts)-1].Kind == "psu" {
			list = t.Device.System.PSUs
		}
		return slices.ContainsFunc(list, func(c swtele.Component) bool { return c.ID == f.Subject.Key() && c.OK.OK })
	}
	return false
}
