package swtele

import (
	"math"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
)

// CounterChange describes two samples of the same cumulative counter.
// A measured zero delta is distinct from missing samples and a reset.
type CounterChange struct {
	Delta Opt[uint64] `json:"delta,omitzero"`
	Reset bool        `json:"reset,omitempty"`
}

// CounterDelta compares previous and current over a positive sample interval.
func CounterDelta(previous, current Opt[uint64], elapsed time.Duration) CounterChange {
	switch {
	case elapsed <= 0 || !previous.OK || !current.OK:
		return CounterChange{}
	case current.V < previous.V:
		return CounterChange{Reset: true}
	default:
		return CounterChange{Delta: Some(current.V - previous.V)}
	}
}

// InboundErrors returns the larger reported inbound error counter. CRC
// and input errors may count the same packets.
func (c Counters) InboundErrors() Opt[uint64] {
	if c.In.Errors.OK && (!c.CRC.OK || c.In.Errors.V > c.CRC.V) {
		return c.In.Errors
	}
	return c.CRC
}

// InboundGrowth returns the larger measured increase in CRC or input errors.
// The counters can overlap, so their increases are compared individually.
func (c Counters) InboundGrowth(previous Counters, elapsed time.Duration) Opt[uint64] {
	crc := CounterDelta(previous.CRC, c.CRC, elapsed).Delta
	input := CounterDelta(previous.In.Errors, c.In.Errors, elapsed).Delta
	if input.OK && (!crc.OK || input.V > crc.V) {
		return input
	}
	return crc
}

// InboundErrorRate is the fraction of received packets with CRC errors,
// using input errors when CRC is absent. A positive packet count is required.
func (c Counters) InboundErrorRate() Opt[float64] {
	errors := c.CRC
	if !errors.OK {
		errors = c.In.Errors
	}
	if !errors.OK || c.In.Packets.Or(0) == 0 {
		return Opt[float64]{}
	}
	return Some(min(1, float64(errors.V)/float64(c.In.Packets.V)))
}

// Load holds the measured utilization percentages in each direction.
type Load struct {
	In, Out Opt[float64]
}

// Peak returns the busier measured direction.
func (l Load) Peak() Opt[float64] {
	if l.Out.OK && (!l.In.OK || l.Out.V > l.In.V) {
		return l.Out
	}
	return l.In
}

// Utilization returns each observed rate as a percentage of the up port's speed.
func (i *Interface) Utilization(config *PortConfig) Load {
	if !i.Up() || i.Disabled(config) || i.Speed.Or(0) == 0 {
		return Load{}
	}
	percent := func(rate Opt[float64]) Opt[float64] {
		if !rate.OK || rate.V < 0 {
			return Opt[float64]{}
		}
		load := rate.V / float64(i.Speed.V) * 100
		if math.IsNaN(load) || math.IsInf(load, 0) {
			return Opt[float64]{}
		}
		return Some(load)
	}
	return Load{In: percent(i.Rates.InBps), Out: percent(i.Rates.OutBps)}
}

// Disabled reports an administratively down or configured shutdown port.
func (i *Interface) Disabled(config *PortConfig) bool {
	return i.Admin == StateDown || config != nil && config.Shutdown.Or(false)
}

// SparePort reports an enabled, down physical port with no known fault or
// aggregation membership. A spare can have unknown or short downtime.
func (d *Device) SparePort(i *Interface, config *PortConfig) bool {
	if i.Kind != KindPhysical || i.Oper != StateDown || i.Admin != StateUp || i.Disabled(config) || i.Aggregate != "" || config != nil && config.Aggregate != "" {
		return false
	}
	// A failed or incomplete exclusion check can hide a reservation or fault.
	for _, dim := range [...]evidence.Dimension{DimInterfaces, DimAggregates, DimSTP, DimConfig} {
		if status := d.Coverage.Status(dim); status != evidence.StatusNotRequested && !status.Complete() {
			return false
		}
	}
	switch i.DownCause {
	case CauseAdmin, CauseErrDisabled, CauseSTP, CauseSuspended, CauseAggregate:
		return false
	case CauseNone, CauseNotConnected, CauseNoXcvr, CauseOther:
		// An empty cage, a disconnected link or an unspecified cause can still be spare.
	}
	key := i.Key()
	for _, group := range d.Aggregates {
		if slices.ContainsFunc(group.Members, func(m AggMember) bool { return InterfaceKey(m.Port) == key }) {
			return false
		}
	}
	for _, p := range d.L2.STP.Ports {
		if InterfaceKey(p.Port) != key {
			continue
		}
		if p.Down {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(p.State)) {
		case "blocking", "blocked", "discarding":
			return false
		}
	}
	return true
}

// DownFor reports the observed downtime of an enabled, down port.
// Never distinguishes an unused port with no last-up timestamp.
func (i *Interface) DownFor(config *PortConfig, observed time.Time) (duration time.Duration, never, known bool) {
	if i.Oper != StateDown || i.Disabled(config) {
		return 0, false, false
	}
	switch {
	case i.Flap.Never:
		return 0, true, true
	case i.Flap.Since.OK && i.Flap.Since.V >= 0:
		return i.Flap.Since.V, false, true
	case i.Flap.LastDown.OK && !i.Flap.LastDown.V.IsZero() && !observed.Before(i.Flap.LastDown.V):
		return observed.Sub(i.Flap.LastDown.V), false, true
	}
	return 0, false, false
}

// SwitchingPort returns the interface supplying the port's switching settings.
func (d *Device) SwitchingPort(i *Interface) *Interface {
	if i.Aggregate != "" {
		if agg := d.Interfaces.Get(i.Aggregate); agg != nil && agg.Switching != nil {
			return agg
		}
	}
	return i
}
