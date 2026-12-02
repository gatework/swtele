package check

import (
	"net/netip"
	"slices"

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
	case "optics.swapped":
		i, p := t.Device.Interfaces.Get(f.Subject.Key()), prevInterface(t, f.Subject.Key())
		return t.Prev != nil && t.Prev.Coverage.Complete(swtele.DimOpticsInv) && t.Device.SampleInterval(t.Prev, swtele.DimOpticsInv) > 0 &&
			i != nil && p != nil && i.Optics != nil && p.Optics != nil && i.Optics.Inventory.Serial != "" && p.Optics.Inventory.Serial != ""
	case "routing.peer_down", "routing.peer_lost", "routing.peer_recent":
		parts := f.Subject.Parts()
		proto := swtele.Protocol(parts[len(parts)-1].Kind)
		return observed(t.Device, proto) && (f.Rule != "routing.peer_lost" || t.Prev != nil && observed(t.Prev, proto))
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
		return a.Speed.OK && b.Speed.OK
	case "link.allowed_vlans":
		return a.Switching != nil && b.Switching != nil && a.Switching.Allowed != nil && b.Switching.Allowed != nil
	case "optics.link_loss":
		return t.complete(peer, swtele.DimOptics) && a.Optics != nil && b.Optics != nil &&
			firstLane(a.Optics).RxPower.Value.OK && firstLane(b.Optics).TxPower.Value.OK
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
