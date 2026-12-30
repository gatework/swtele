package check

import (
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// ErrorGrowth describes the counters behind an archived error finding.
// A counter delta and its packet denominator have independent coverage.
type ErrorGrowth struct {
	Counters     []string
	MissingRatio bool
	Reset        bool
}

// Growth rechecks the exact interface and interval. Old archives may have
// recorded a finding without identifying its underlying counters.
func (t *Target) Growth(f assess.Finding) ErrorGrowth {
	var g ErrorGrowth
	elapsed := t.Elapsed()
	if elapsed <= 0 || !t.Device.Coverage.Complete(swtele.DimCounters) {
		return g
	}
	port := f.Subject.Key()
	p, i := prevInterface(t, port), t.Device.Interfaces.Get(port)
	if p == nil || i == nil {
		return g
	}
	for _, c := range errorCounters {
		if !mentionsCounter(f.Fields, c.name) {
			continue
		}
		d := swtele.CounterDelta(c.get(p), c.get(i), elapsed)
		if d.Reset {
			g.Reset = true
		}
		if d.Delta.Or(0) == 0 {
			continue
		}
		g.Counters = append(g.Counters, c.name)
		before, after := p.Counters.In.Packets, i.Counters.In.Packets
		if c.outbound {
			before, after = p.Counters.Out.Packets, i.Counters.Out.Packets
		}
		packets := swtele.CounterDelta(before, after, elapsed)
		g.MissingRatio = g.MissingRatio || packets.Delta.Or(0) == 0
	}
	return g
}

func mentionsCounter(fields []evidence.Field, name string) bool {
	for _, f := range fields {
		if f.Key == "counter" && f.Value == name {
			return true
		}
	}
	return false
}
