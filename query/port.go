package query

import (
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// PortRow is one port with its context.
type PortRow struct {
	Device *swtele.Device
	Port   *swtele.Interface
	Role   topology.Role
	// MACs is how many endpoints the port learned.
	MACs int
	// Peer is the far end of the link, when the topology knows one.
	Peer    topology.End
	HasPeer bool
	// Prev is the same port in the previous batch, or nil.
	Prev    *swtele.Interface
	Elapsed time.Duration
	// Config is the port's configured intent, or nil.
	Config *swtele.PortConfig
}

// Ports returns the physical and aggregate ports of devs.
func (c Context) Ports(devs []*swtele.Device) []PortRow {
	var out []PortRow
	for _, d := range devs {
		d = c.Ledger.ViewOf(d)
		prev := c.prev(d)
		elapsed := d.SampleInterval(prev, swtele.DimCounters)
		for _, i := range d.Interfaces.All() {
			if i.Kind != swtele.KindPhysical && i.Kind != swtele.KindAggregate && i.Kind != swtele.KindMgmt {
				continue
			}
			r := PortRow{Device: d, Port: i, Role: c.Graph.Role(d, i.Name), MACs: c.Ledger.PortMACs(d, i.Name), Elapsed: elapsed}
			r.Peer, r.HasPeer = c.Graph.Peer(d, i.Name)
			if prev != nil {
				r.Prev = prev.Interfaces.Get(i.Name)
			}
			r.Config = d.Config.Port(i.Name)
			out = append(out, r)
		}
	}
	return out
}

// Port is a port predicate.
type Port = func(PortRow) bool

// Status matches an operational state, administrative shutdown or a named down cause.
func Status(s string) Port {
	return func(r PortRow) bool {
		i := r.Port
		switch s {
		case "up", "down", "standby", "testing", "monitoring":
			return i.Oper == swtele.State(s) && !i.Disabled(r.Config)
		case "unknown":
			return i.Oper == swtele.StateUnknown && !i.Disabled(r.Config)
		case "admin-down":
			return i.Disabled(r.Config)
		case "err-disabled":
			return i.DownCause == swtele.CauseErrDisabled
		case "stp-down":
			return i.DownCause == swtele.CauseSTP
		}
		return false
	}
}

// DownFor returns how long a down port has been down, and whether that is
// known: never up, or the time since its last flap or down event.
func DownFor(r PortRow) (d time.Duration, never, ok bool) {
	return r.Port.DownFor(r.Config, r.Device.CollectedAt(swtele.DimFlap))
}

// Idle matches a down, enabled physical port down for at least window
// (or never up): a port to reclaim.
func Idle(window time.Duration) Port {
	return func(r PortRow) bool {
		if !r.Device.SparePort(r.Port, r.Config) {
			return false
		}
		d, never, ok := DownFor(r)
		return ok && (never || d >= window)
	}
}

// ErrorCount returns the inbound error total (CRC or input errors).
func ErrorCount(i *swtele.Interface) uint64 {
	return i.Counters.InboundErrors().Or(0)
}

// ErrorRate returns the inbound error share, or zero when it is unknown.
// Counters.InboundErrorRate preserves absence for filters and reports.
func ErrorRate(i *swtele.Interface) float64 { return i.Counters.InboundErrorRate().Or(0) }

// Growth returns how much the inbound errors grew since the previous
// batch, and whether it is known (both present and not cleared).
func Growth(r PortRow) (uint64, bool) {
	if r.Prev == nil {
		return 0, false
	}
	return r.Port.Counters.InboundGrowth(r.Prev.Counters, r.Elapsed).Get()
}

// Errors matches ports with inbound errors.
func Errors() Port { return func(r PortRow) bool { return ErrorCount(r.Port) > 0 } }

// Growing matches ports whose errors grew since the previous batch.
func Growing() Port {
	return func(r PortRow) bool {
		g, ok := Growth(r)
		return ok && g > 0
	}
}

// RateAbove matches ports whose error rate exceeds limit.
func RateAbove(limit float64) Port {
	return func(r PortRow) bool {
		rate := r.Port.Counters.InboundErrorRate()
		return rate.OK && rate.V > limit
	}
}

// CounterReading pairs a named cumulative counter with its measured change.
type CounterReading struct {
	swtele.CounterChange

	Name  string             `json:"name"`
	Total swtele.Opt[uint64] `json:"total"`
}

type counterField struct {
	name string
	read func(swtele.Counters) swtele.Opt[uint64]
}

var counterKinds = map[string][]counterField{
	"crc":      {{"crc", func(c swtele.Counters) swtele.Opt[uint64] { return c.CRC }}},
	"giants":   {{"giants", func(c swtele.Counters) swtele.Opt[uint64] { return c.Giants }}},
	"runts":    {{"runts", func(c swtele.Counters) swtele.Opt[uint64] { return c.Runts }}},
	"discards": {{"in_discards", func(c swtele.Counters) swtele.Opt[uint64] { return c.In.Discards }}, {"out_discards", func(c swtele.Counters) swtele.Opt[uint64] { return c.Out.Discards }}},
	"pause":    {{"in_pause", func(c swtele.Counters) swtele.Opt[uint64] { return c.In.Pause }}, {"out_pause", func(c swtele.Counters) swtele.Opt[uint64] { return c.Out.Pause }}},
}

// CounterNames lists the directional counters of a kind in display order.
func CounterNames(kind string) []string {
	fields := counterKinds[kind]
	names := make([]string, len(fields))
	for i, field := range fields {
		names[i] = field.name
	}
	return names
}

// ReadCounters reports both directions separately when the device exposes them.
func ReadCounters(r PortRow, kind string) []CounterReading {
	var before swtele.Counters
	if r.Prev != nil {
		before = r.Prev.Counters
	}
	fields := counterKinds[kind]
	readings := make([]CounterReading, 0, len(fields))
	for _, field := range fields {
		current := field.read(r.Port.Counters)
		readings = append(readings, CounterReading{Name: field.name, Total: current, CounterChange: swtele.CounterDelta(field.read(before), current, r.Elapsed)})
	}
	return readings
}

// Kind matches ports with a nonzero counter of the selected kind.
func Kind(kind string) Port {
	return func(r PortRow) bool {
		for _, f := range counterKinds[kind] {
			if f.read(r.Port.Counters).Or(0) > 0 {
				return true
			}
		}
		return false
	}
}

// KindGrowth reports the largest observed directional increase for the kind.
// A blank kind selects the established inbound-error measure.
func KindGrowth(r PortRow, kind string) (uint64, bool) {
	if kind == "" {
		return Growth(r)
	}
	if r.Prev == nil {
		return 0, false
	}
	var n uint64
	var known bool
	for _, f := range counterKinds[kind] {
		d := swtele.CounterDelta(f.read(r.Prev.Counters), f.read(r.Port.Counters), r.Elapsed)
		if d.Delta.OK {
			known = true
			n = max(n, d.Delta.V)
		}
	}
	return n, known
}

// Flapping matches ports whose link changed within window.
func Flapping(window time.Duration) Port {
	return func(r PortRow) bool {
		s, ok := r.Port.Flap.Since.Get()
		return ok && !r.Port.Flap.Never && s < window
	}
}

// HalfDuplex matches up ports running half duplex.
func HalfDuplex() Port {
	return func(r PortRow) bool { return r.Port.Up() && r.Port.Duplex == swtele.DuplexHalf }
}

// SpeedBelow matches up ports slower than bps.
func SpeedBelow(bps uint64) Port {
	return func(r PortRow) bool { s, ok := r.Port.Speed.Get(); return r.Port.Up() && ok && s < bps }
}

// Utilization returns the busier direction's load in percent of speed.
func Utilization(i *swtele.Interface) (float64, bool) {
	return i.Utilization(nil).Peak().Get()
}

// UtilAbove matches ports loaded above pct.
func UtilAbove(pct float64) Port {
	return func(r PortRow) bool { u := r.Port.Utilization(r.Config).Peak(); return u.OK && u.V >= pct }
}

// Mode matches the switching mode (access, trunk, hybrid, routed).
func Mode(m string) Port {
	return func(r PortRow) bool { return r.Port.Switching != nil && string(r.Port.Switching.Mode) == m }
}

// VLAN matches ports carrying vlan (access VLAN or allowed on a trunk).
func VLAN(vlan int) Port {
	return func(r PortRow) bool {
		sw := r.Port.Switching
		if sw == nil {
			return false
		}
		return sw.PVID.Or(0) == vlan || sw.Allowed != nil && sw.Allowed.Contains(vlan)
	}
}

// Role matches the topology role (edge, infra, stack, unused).
func Role(role string) Port { return func(r PortRow) bool { return string(r.Role) == role } }

// Desc matches a description containing keyword, case-insensitively.
func Desc(keyword string) Port {
	k := strings.ToLower(keyword)
	return func(r PortRow) bool { return strings.Contains(strings.ToLower(r.Port.Desc), k) }
}

// NoDesc matches up physical ports without a description.
func NoDesc() Port {
	return func(r PortRow) bool {
		return r.Port.Up() && r.Port.Kind == swtele.KindPhysical && strings.TrimSpace(r.Port.Desc) == ""
	}
}

// DescMismatch matches infrastructure ports whose description does not
// name the neighbor the topology sees.
func DescMismatch() Port {
	return func(r PortRow) bool {
		if !r.HasPeer || r.Peer.Device == nil || r.Port.Desc == "" {
			return false
		}
		d := strings.ToUpper(r.Port.Desc)
		return !strings.Contains(d, strings.ToUpper(r.Peer.Device.Name()))
	}
}

// MACsAbove matches edge ports that learned more than n endpoints: an
// unmanaged switch or hub behind an access port.
func MACsAbove(n int) Port {
	return func(r PortRow) bool { return r.Role == topology.RoleEdge && r.MACs > n }
}

// Drift returns how the port differs from its configuration, or nil.
func Drift(r PortRow) []string {
	c, i := r.Config, r.Port
	if c == nil {
		return nil
	}
	var out []string
	if i.Switching != nil && c.Mode != swtele.ModeUnknown && c.Mode != swtele.ModeRouted &&
		i.Switching.Mode != swtele.ModeUnknown && i.Switching.Mode != c.Mode && i.Aggregate == "" {
		out = append(out, "mode")
	}
	if i.Switching != nil && i.Switching.Allowed != nil && c.Allowed != nil && c.Mode == swtele.ModeTrunk &&
		i.Switching.Mode == swtele.ModeTrunk && i.Aggregate == "" && !i.Switching.Allowed.Equal(*c.Allowed) {
		out = append(out, "vlans")
	}
	if shut, ok := c.Shutdown.Get(); ok && i.Admin != swtele.StateUnknown && i.Kind == swtele.KindPhysical && (i.Admin == swtele.StateDown) != shut {
		out = append(out, "admin")
	}
	if i.Kind == swtele.KindPhysical && swtele.InterfaceKey(i.Aggregate) != swtele.InterfaceKey(c.Aggregate) {
		out = append(out, "aggregate")
	}
	return out
}

// Drifted matches ports differing from their configuration.
func Drifted() Port { return func(r PortRow) bool { return len(Drift(r)) > 0 } }

// SortPorts orders rows by device, then interface name.
func SortPorts(rows []PortRow) {
	sortDevices(rows, func(r PortRow) *swtele.Device { return r.Device })
}
