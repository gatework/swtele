package check

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
)

// Comparable reports whether the object and any baseline required by a rule
// were observed. The caller also checks the engine outcome for this rule.
func (t *Target) Comparable(f assess.Finding) bool {
	if peer := slices.IndexFunc(f.Fields, func(field evidence.Field) bool { return field.Key == "peer_mgmt" }); peer >= 0 {
		return t.comparableLink(f, f.Fields[peer].Value)
	}
	switch f.Rule {
	case "counters.error_history":
		i := t.Device.Interfaces.Get(f.Subject.Key())
		return i != nil && i.Kind == swtele.KindPhysical && i.Counters.InboundErrors().OK
	case "capacity.utilization":
		i := t.Device.Interfaces.Get(f.Subject.Key())
		if i == nil {
			return false
		}
		load := i.Utilization(t.Device.Config.Port(i.Name))
		return slices.ContainsFunc(f.Fields, func(field evidence.Field) bool {
			return field.Key == "direction" && (field.Value == "入" && load.In.OK || field.Value == "出" && load.Out.OK)
		})
	case "counters.error_growth", "counters.discard_growth", "flap.resets":
		return t.comparableCounters(f)
	case "stack.member_lost":
		return t.Prev != nil && t.Prev.Coverage.Complete(swtele.DimStack) &&
			t.Device.SampleInterval(t.Prev, swtele.DimStack) > 0
	case "optics.rx_power", "optics.rx_margin", "optics.module", "optics.lane_imbalance":
		return t.measuredOptics(f)
	case "optics.swapped":
		i, p := t.Device.Interfaces.Get(f.Subject.Key()), prevInterface(t, f.Subject.Key())
		return t.Prev != nil && t.Prev.Coverage.Complete(swtele.DimOpticsInv) && t.Device.SampleInterval(t.Prev, swtele.DimOpticsInv) > 0 &&
			i != nil && p != nil && i.Optics != nil && p.Optics != nil && i.Optics.Inventory.Serial != "" && p.Optics.Inventory.Serial != ""
	case "routing.peer_down", "routing.peer_lost", "routing.peer_recent":
		parts := f.Subject.Parts()
		proto := swtele.Protocol(parts[len(parts)-1].Kind)
		peer := swtele.Peer{Proto: proto, VRF: findingValue(f, "vrf"), Family: findingValue(f, "family"), Process: findingValue(f, "process")}
		dim := peer.Dimension()
		return t.complete(t.Device, dim) && t.Device.L3.ObservedPeerTable(peer) && (f.Rule != "routing.peer_lost" ||
			t.Prev != nil && t.Prev.Coverage.Complete(dim) && t.Prev.L3.ObservedPeerTable(peer) && t.Device.SampleInterval(t.Prev, dim) > 0)
	case "health.cpu":
		return slices.ContainsFunc(t.Device.System.CPU, func(c swtele.CPULoad) bool {
			return c.Unit.String() == f.Subject.Key() && (c.Min5.OK || c.Now.OK)
		})
	case "health.memory":
		return slices.ContainsFunc(t.Device.System.Memory, func(m swtele.MemoryUsage) bool {
			_, ok := m.UsedPercent()
			return m.Unit.String() == f.Subject.Key() && ok
		})
	default:
		return true
	}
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
	if err != nil {
		return false
	}
	peer := t.Ledger.ByMgmt(addr)
	if peer == nil || !t.complete(peer, swtele.DimNeighbors) {
		return false
	}
	if f.Rule == "link.one_way" {
		return true
	}
	if !t.complete(peer, swtele.DimInterfaces) {
		return false
	}
	a := t.Device.Interfaces.Get(f.Subject.Key())
	n := slices.IndexFunc(f.Fields, func(field evidence.Field) bool { return field.Key == "peer_port" })
	if a == nil || n < 0 {
		return false
	}
	b := peer.Interfaces.Get(f.Fields[n].Value)
	if b == nil {
		return false
	}
	switch f.Rule {
	case "link.mtu_mismatch":
		return a.MTU.OK && b.MTU.OK
	case "link.speed_mismatch":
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
	case "link.allowed_vlans":
		return a.Switching != nil && b.Switching != nil && a.Switching.Allowed != nil && b.Switching.Allowed != nil
	case "optics.link_loss":
		return t.complete(peer, swtele.DimOptics) && singleLane(a.Optics) && singleLane(b.Optics) &&
			a.Optics.Lanes[0].RxPower.Value.OK && b.Optics.Lanes[0].TxPower.Value.OK
	default:
		return true
	}
}

// A reset, a missing counter, and replaying the same sample all yield an
// unknown delta. Every counter responsible for the finding must be comparable.
func (t *Target) comparableCounters(f assess.Finding) bool {
	i, p := t.Device.Interfaces.Get(f.Subject.Key()), prevInterface(t, f.Subject.Key())
	elapsed := t.Elapsed()
	if i == nil || p == nil || elapsed <= 0 {
		return false
	}
	known := func(a, b swtele.Opt[uint64]) bool { return swtele.CounterDelta(a, b, elapsed).Delta.OK }
	switch f.Rule {
	case "counters.discard_growth":
		return known(p.Counters.Out.Discards, i.Counters.Out.Discards)
	case "flap.resets":
		return known(p.Counters.Resets, i.Counters.Resets)
	default:
		for _, field := range f.Fields {
			if field.Key != "counter" {
				continue
			}
			for _, c := range errorCounters {
				if c.name == field.Value && !known(c.get(p), c.get(i)) {
					return false
				}
			}
		}
		return i.Kind == swtele.KindPhysical
	}
}
