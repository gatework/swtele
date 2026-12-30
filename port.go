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

// ClearAge returns the elapsed time since a device reported a clear.
// Never cleared, absent and contradictory observations have no age.
func (c Counters) ClearAge() Opt[time.Duration] {
	if c.NeverCleared || c.SinceClear.Or(-1) < 0 {
		return Opt[time.Duration]{}
	}
	return c.SinceClear
}

// ClearedDuring reports an explicit counter clear after the previous sample.
// A device can accumulate more errors than the old total after a clear, so a
// numeric decrease alone cannot detect every reset.
func (c Counters) ClearedDuring(elapsed time.Duration) bool {
	age, ok := c.ClearAge().Get()
	return ok && age < elapsed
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
	if c.ClearedDuring(elapsed) {
		return Opt[uint64]{}
	}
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
// The configuration argument is retained for callers using the original API.
// Configured shutdown cannot invalidate an observed rate on an active link.
func (i *Interface) Utilization(_ *PortConfig) Load {
	if !i.Up() || i.Admin == StateDown || i.Speed.Or(0) == 0 {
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

// Disabled reports an observed administrative shutdown. The configuration
// argument is retained for compatibility. SparePort also checks reservations.
func (i *Interface) Disabled(_ *PortConfig) bool { return i.Admin == StateDown }

// SparePort reports an enabled, down physical port with no known fault or
// aggregation membership. A spare can have unknown or short downtime.
func (d *Device) SparePort(i *Interface, config *PortConfig) bool {
	if i.Kind != KindPhysical || i.Oper != StateDown || i.Admin != StateUp || i.Aggregate != "" || config != nil && (config.Shutdown.Or(false) || config.Aggregate != "") {
		return false
	}
	if len(i.Addresses) > 0 || i.Switching != nil && reservedMode(i.Switching.Mode) ||
		config != nil && (len(config.Addresses) > 0 || config.VPC != "" || reservedMode(config.Mode)) {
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
	if d.AccessSessions[key] != (AccessSummary{}) || d.stackPort(key) {
		return false
	}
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

func reservedMode(mode PortMode) bool {
	return mode == ModeTrunk || mode == ModeHybrid || mode == ModeRouted
}

func (d *Device) stackPort(key string) bool {
	if d.Config != nil && slices.ContainsFunc(d.Config.MADBFD, func(p string) bool { return InterfaceKey(p) == key }) {
		return true
	}
	if d.Stack == nil {
		return false
	}
	if slices.ContainsFunc(d.Stack.Links, func(l StackLink) bool { return InterfaceKey(l.Interface) == key }) {
		return true
	}
	mad := d.Stack.MAD
	return mad != nil && (InterfaceKey(mad.Interface) == key ||
		slices.ContainsFunc(mad.Members, func(m MADMember) bool { return InterfaceKey(m.Port) == key }))
}

// IdleGaps lists observations to verify before reviewing a spare candidate.
// Even complete local telemetry cannot prove that an owner has released a port.
func (d *Device) IdleGaps(i *Interface, coverage evidence.Coverage, skew time.Duration) []string {
	var gaps []string
	var first, last time.Time
	for _, dim := range [...]evidence.Dimension{DimInterfaces, DimFlap, DimNeighbors, DimMAC, DimAggregates, DimSTP, DimConfig} {
		at := d.CollectedAt(dim)
		if !coverage.Complete(dim) || at.IsZero() || dim == DimConfig && (d.Config == nil || d.Config.TimeBasis != "observed") {
			gaps = append(gaps, string(dim))
			continue
		}
		if first.IsZero() || at.Before(first) {
			first = at
		}
		if at.After(last) {
			last = at
		}
	}
	if skew > 0 && last.Sub(first) > skew {
		gaps = append(gaps, "sample_window")
	}
	if i.Flap.Never && (!d.System.Uptime.OK || !coverage.Complete(DimVersion) || d.CollectedAt(DimVersion).IsZero()) {
		gaps = append(gaps, "uptime")
	}
	if i.Switching == nil || i.Switching.Mode == ModeUnknown {
		gaps = append(gaps, "port_mode")
	}
	if i.Desc != "" {
		gaps = append(gaps, "description")
	}
	return gaps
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
