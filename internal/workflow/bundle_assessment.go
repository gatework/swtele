package workflow

import (
	"math"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
	"github.com/gatework/swtele/priority"
	"github.com/gatework/swtele/topology"
)

// ObservedBundle summarizes the selected members seen in a historical batch.
// Capacity is the sum of line rates, not available traffic headroom.
type ObservedBundle struct {
	Active   *int     `json:"active,omitempty"`
	Capacity *uint64  `json:"capacity,omitempty"`
	Members  []string `json:"members,omitempty"`
	MinLinks *int     `json:"min_links,omitempty"`
}

// BundleAssessment compares selected operational members before and after
// one withdrawal. Capacity is an upper bound, rates are observed demand
// before the change. A nil measurement never represents a measured zero.
type BundleAssessment struct {
	ActivePorts    []string           `json:"active_ports,omitempty"`
	ActiveBefore   *int               `json:"active_before,omitempty"`
	ActiveAfter    *int               `json:"active_after,omitempty"`
	CapacityBefore *uint64            `json:"capacity_before,omitempty"`
	CapacityAfter  *uint64            `json:"capacity_after,omitempty"`
	MinLinks       *int               `json:"min_links,omitempty"`
	InBPS          *float64           `json:"in_bps,omitempty"`
	OutBPS         *float64           `json:"out_bps,omitempty"`
	WindowSeconds  float64            `json:"window_seconds,omitempty"`
	Gaps           []string           `json:"gaps,omitempty"`
	Risks          []string           `json:"risks,omitempty"`
	MemberRisks    []BundleMemberRisk `json:"member_risks,omitempty"`
}

// BundleMemberRisk points to the surviving physical interface to verify.
type BundleMemberRisk struct {
	Port   string `json:"port,omitempty"`
	Reason string `json:"reason"`
}

// StackWithdrawal tests a physical IRF link against reciprocal logical
// adjacencies. An incomplete IRF observation is still a stack operation.
func (v *View) StackWithdrawal(d *swtele.Device, port string) (split *bool, applicable bool) {
	if d == nil || d.Stack == nil {
		return nil, false
	}
	result, applies := d.Stack.SplitAfter(port)
	if !applies || !result.OK || !usableForWithdrawal(v.Measurements().Ref(d, port, swtele.DimStack)) {
		return nil, applies
	}
	return &result.V, true
}

func usableForWithdrawal(r ObservationRef) bool {
	return r.Gap == "" && r.Source != string(cache.SourceReused)
}

// MaintenanceBundle removes a physical member or the entire named group.
// It does not promote standby members or predict a renegotiated link.
func (v *View) MaintenanceBundle(d *swtele.Device, group, remove string) BundleAssessment {
	unknown := BundleAssessment{Gaps: []string{"member_state_unknown"}}
	if d == nil || group == "" || remove == "" {
		return unknown
	}
	a := d.Aggregate(group)
	if a == nil {
		return unknown
	}
	index := v.Measurements()
	var w topology.Window
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAggregates} {
		ref := index.Ref(d, group, dim)
		if !usableForWithdrawal(ref) {
			return unknown
		}
		w = w.With(ref.ObservedAt)
	}
	known := priority.ActiveMembers(d, index.observed.round, v.Manifest.ObservationSkew)
	before, ok := known[swtele.InterfaceKey(group)]
	if !ok {
		return unknown
	}
	// A selected physical member cannot override an explicit group failure.
	// With contradictory evidence, an operational capacity is unverified.
	logical := d.Interfaces.Get(a.Name)
	if before > 0 && (a.ForwardingDown() || logical != nil && logical.ForwardingDown()) {
		unknown.Risks = []string{"already_down"}
		return unknown
	}
	remaining := *a
	remaining.Members = nil
	key := swtele.InterfaceKey(remove)
	whole := key == swtele.InterfaceKey(group)
	matched := whole
	for _, m := range a.Members {
		if whole || swtele.InterfaceKey(m.Port) == key {
			matched = true
		} else if m.Selected {
			remaining.Members = append(remaining.Members, m)
		}
	}
	if !matched {
		return unknown
	}
	after := len(remaining.Members)
	out := BundleAssessment{ActiveBefore: &before, ActiveAfter: &after,
		CapacityBefore: memberCapacity(d, *a), CapacityAfter: memberCapacity(d, remaining)}
	for _, m := range a.Members {
		if m.Selected {
			out.ActivePorts = append(out.ActivePorts, PublicPort(m.Port))
		}
	}
	slices.Sort(out.ActivePorts)
	if a.MinLinks.OK && a.MinLinks.V > 0 {
		out.MinLinks = &a.MinLinks.V
		if after < a.MinLinks.V {
			out.Risks = append(out.Risks, "min_links")
		}
	} else if after > 0 && after < before {
		out.Gaps = append(out.Gaps, "min_links_unknown")
	}
	if out.CapacityBefore == nil || out.CapacityAfter == nil {
		out.Gaps = append(out.Gaps, "capacity_unknown")
	}
	out.checkSurvivors(index, d, remaining, w)
	out.measureDemand(index, d, *a, w)
	return out
}

func (x *MeasurementIndex) aligned(d *swtele.Device, dim evidence.Dimension, w topology.Window) bool {
	ref := x.Ref(d, "", dim)
	_, ok := w.Add(ref.ObservedAt, x.view.Manifest.ObservationSkew)
	return ok && usableForWithdrawal(ref)
}

func missingLACP(a swtele.Aggregate) bool {
	return a.Mode == swtele.AggLACP && slices.ContainsFunc(a.Members, func(m swtele.AggMember) bool {
		return m.Selected && (m.Flags == "" || m.PartnerFlags == "")
	})
}

func (b *BundleAssessment) checkSurvivors(x *MeasurementIndex, d *swtele.Device, a swtele.Aggregate, w topology.Window) {
	irf := d.Stack != nil && d.Stack.Kind == swtele.StackIRF && len(d.Stack.Members) > 1
	placed := irf && x.aligned(d, swtele.DimStack, w)
	units := map[int]bool{}
	var lacpBad, quality bool
	before := x.view.previous.Measurements()
	for _, m := range a.Members {
		if placed {
			id, ok := d.Stack.IRFMember(m.Port)
			placed = ok
			units[id] = true
		}
		if m.LACPAbnormal() {
			lacpBad = true
			b.MemberRisks = append(b.MemberRisks, BundleMemberRisk{Port: PublicPort(m.Port), Reason: "lacp_unhealthy"})
		}
		if reason := x.survivorRisk(d, m.Port, w, before); reason != "" {
			quality = true
			b.MemberRisks = append(b.MemberRisks, BundleMemberRisk{Port: PublicPort(m.Port), Reason: reason})
		}
	}
	if lacpBad {
		b.Risks = append(b.Risks, "lacp_unhealthy")
	}
	if missingLACP(a) {
		b.Gaps = append(b.Gaps, "lacp_unverified")
	}
	if quality {
		b.Risks = append(b.Risks, "survivor_quality")
	}
	if len(a.Members) > 1 && irf {
		if !placed {
			b.Gaps = append(b.Gaps, "stack_members_unverified")
		} else if len(units) == 1 {
			b.Risks = append(b.Risks, "irf_concentrated")
		}
	}
}

// A cumulative total, a reset or an unsupported transceiver is not an
// actionable signal. Counter measurements enforce identity and clock checks.
func (x *MeasurementIndex) survivorRisk(d *swtele.Device, port string, w topology.Window, before *MeasurementIndex) string {
	i := d.Interfaces.Get(port)
	if i.ForwardingDown() {
		return "protocol_down"
	}
	if i.Duplex == swtele.DuplexHalf {
		return "half_duplex"
	}
	if o := i.Optics; o != nil && o.Present && o.DOM != swtele.DOMUnsupported && x.aligned(d, swtele.DimOptics, w) {
		for _, lane := range o.Lanes {
			if lvl := lane.RxPower.Level(); lane.RxPower.Dark() || lvl == swtele.LevelWarn || lvl == swtele.LevelAlarm {
				return "rx_power"
			}
		}
	}
	if before == nil {
		return ""
	}
	if !i.Flap.Never && i.Flap.Since.OK && i.Flap.Since.V >= 0 && x.aligned(d, swtele.DimFlap, w) {
		old := before.view.Ledger.ByMgmt(d.Identity.Mgmt)
		if usableForWithdrawal(before.Ref(old, port, swtele.DimFlap)) && !x.hardwareChanged(d, before, old) && i.Flap.Since.V < d.SampleInterval(old, swtele.DimFlap) {
			return "flap"
		}
	}
	if x.aligned(d, swtele.DimCounters, w) {
		for _, metric := range []metrics.Metric{metrics.CRC, metrics.Errors, metrics.OutputErrors, metrics.Discards, metrics.InDiscards} {
			m := x.Read(d, port, string(metric), before)
			if m.Delta != nil && *m.Delta > 0 && m.Previous.Source != string(cache.SourceReused) {
				return string(metric)
			}
		}
	}
	return ""
}

// Prefer one logical sample, otherwise sum an entire cohort of selected
// members over a common averaging interval. Never add the two directions.
func (b *BundleAssessment) measureDemand(x *MeasurementIndex, d *swtele.Device, a swtele.Aggregate, w topology.Window) {
	if x.aligned(d, swtele.DimRates, w) {
		if i := d.Interfaces.Get(a.Name); i != nil && i.Rates.Window > 0 {
			b.setDemand(i.Rates)
		}
		if b.InBPS == nil || b.OutBPS == nil {
			physical := memberDemand(d, a)
			if b.WindowSeconds == 0 || validDemand(physical.InBps) && validDemand(physical.OutBps) {
				b.setDemand(physical)
			}
		}
	}
	if b.InBPS == nil || b.OutBPS == nil {
		b.Gaps = append(b.Gaps, "rates_incomplete")
	}
}

func validDemand(rate swtele.Opt[float64]) bool {
	return rate.OK && rate.V >= 0 && !math.IsInf(rate.V, 0)
}

func (b *BundleAssessment) setDemand(r swtele.Rates) {
	if validDemand(r.InBps) {
		b.InBPS = &r.InBps.V
	}
	if validDemand(r.OutBps) {
		b.OutBPS = &r.OutBps.V
	}
	if b.InBPS != nil || b.OutBPS != nil {
		b.WindowSeconds = r.Window.Seconds()
	}
}

func memberDemand(d *swtele.Device, a swtele.Aggregate) swtele.Rates {
	var window time.Duration
	in, out := swtele.Some(0.0), swtele.Some(0.0)
	for _, m := range a.Members {
		if !m.Selected {
			continue
		}
		i := d.Interfaces.Get(m.Port)
		if i == nil || i.Rates.Window <= 0 || window > 0 && i.Rates.Window != window {
			return swtele.Rates{}
		}
		window = i.Rates.Window
		in.OK = in.OK && validDemand(i.Rates.InBps)
		out.OK = out.OK && validDemand(i.Rates.OutBps)
		in.V += i.Rates.InBps.V
		out.V += i.Rates.OutBps.V
	}
	if window == 0 {
		return swtele.Rates{}
	}
	return swtele.Rates{Window: window, InBps: in, OutBps: out}
}
