package workflow

import (
	"cmp"
	"context"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// MemberScenario is one independent withdrawal, never a cumulative sequence.
// Replay the port with the same device key and batch for full path evidence.
type MemberScenario struct {
	Port                   string   `json:"port"`
	Verdict                string   `json:"verdict"`
	ActiveAfter            *int     `json:"active_after,omitempty"`
	PeerActiveAfter        *int     `json:"peer_active_after,omitempty"`
	CapacityAfter          *uint64  `json:"capacity_after,omitempty"`
	EffectiveCapacityAfter *uint64  `json:"effective_capacity_after,omitempty"`
	Lost                   int      `json:"lost"`
	Degraded               int      `json:"degraded"`
	Preexisting            int      `json:"preexisting"`
	Unknown                int      `json:"unknown"`
	Risks                  []string `json:"risks"`
	Gaps                   []string `json:"gaps"`
	Comparison             string   `json:"comparison,omitempty"`
	ObservedChanges        []string `json:"observed_changes,omitempty"`
}

func (v *View) maintenanceMembers(ctx context.Context, d *swtele.Device, group string, o MaintenanceOptions) (ExposureReport, error) {
	r := ExposureReport{NetworkScope: v.networkScope(d, group), Items: []Exposure{}}
	m := &MaintenanceReport{Object: "members", Group: PublicPort(group), Verdict: "unknown", Paths: []MaintenancePath{}, Risks: []string{}, Gaps: []string{}}
	r.Maintenance = m
	m.Historical = v.latestAtOpen != "" && v.latestAtOpen != v.Ledger.Batch
	if m.Historical {
		o.Now = v.Ledger.At
	}
	if o.Previous != nil {
		m.Compare, m.Comparison = o.Previous.Ledger.Batch, "unverified"
	}
	w := withdrawal{v: v, root: d, opts: o, report: m, obs: v.networkEvidence(), refs: map[*swtele.Device]map[evidence.Dimension]ObservationRef{}}
	ports := w.memberPorts(group)
	o.EachMember = false
	// Charge setup work even for disconnected or broken components where
	// walking the graph would consume no edge budget.
	cost := 1 + len(ports) + len(v.Ledger.Devices())
	for i, p := range ports {
		if *o.budget < cost || i >= maxNetworkItems {
			m.UnverifiedMembers += len(ports) - i
			w.gap("traversal_limit")
			break
		}
		*o.budget -= cost
		s, err := v.Maintenance(ctx, d, p, o)
		if err != nil {
			return ExposureReport{}, err
		}
		m.addMemberScenario(p, s.Maintenance)
	}
	m.rankMembers()
	for _, g := range m.Gaps {
		networkGap(&r.NetworkScope, g)
	}
	return r, ctx.Err()
}

func (w *withdrawal) memberPorts(group string) []string {
	d, m := w.root, w.report
	if w.v.Graph == nil || w.v.restrictedTopology {
		w.gap("restricted_topology")
		return nil
	}
	a := d.Aggregate(group)
	if group == "" || a == nil || len(a.Members) == 0 {
		w.gap("members_unverified")
		return nil
	}
	m.Group = PublicPort(a.Name)
	agg, ports := w.ref(d, swtele.DimAggregates), w.ref(d, swtele.DimInterfaces)
	m.ObservedAt = agg.ObservedAt
	w.gap(agg.Gap)
	w.gap(ports.Gap)
	if len(m.Gaps) > 0 {
		m.UnverifiedMembers = len(a.Members)
		return nil
	}
	counts := map[string]int{}
	for _, g := range d.Aggregates {
		for _, member := range g.Members {
			counts[swtele.InterfaceKey(member.Port)]++
		}
	}
	var known []string
	for _, member := range a.Members {
		i := d.Interfaces.Get(member.Port)
		active, ok := member.Operational(i, group)
		if !ok || counts[swtele.InterfaceKey(member.Port)] != 1 || PublicPort(member.Port) == "" {
			m.UnverifiedMembers++
			w.gap("member_state_unknown")
		} else if active {
			known = append(known, member.Port)
		}
	}
	if len(known) == 0 {
		w.gap("members_unverified")
	}
	slices.Sort(known)
	return known
}

func (m *MaintenanceReport) addMemberScenario(port string, s *MaintenanceReport) {
	row := MemberScenario{Port: port, Verdict: s.Verdict, Lost: s.Lost, Degraded: s.Degraded, Unknown: s.Unknown, Preexisting: s.Preexisting,
		Risks: s.Risks, Gaps: s.Gaps, EffectiveCapacityAfter: s.EffectiveCapacityAfter, Comparison: s.Comparison, ObservedChanges: s.ObservedChanges}
	if s.Bundle != nil {
		row.ActiveAfter, row.CapacityAfter = s.Bundle.ActiveAfter, s.Bundle.CapacityAfter
	}
	if s.PeerBundle != nil {
		row.PeerActiveAfter = s.PeerBundle.ActiveAfter
	}
	for _, g := range row.Gaps {
		addCode(&m.Gaps, g)
	}
	for _, r := range row.Risks {
		addCode(&m.Risks, r)
	}
	for _, c := range row.ObservedChanges {
		addCode(&m.ObservedChanges, c)
	}
	m.MemberScenarios = append(m.MemberScenarios, row)
}

func (m *MaintenanceReport) rankMembers() {
	if len(m.MemberScenarios) == 0 {
		return
	}
	order := []string{"loss", "overload", "risk", "unknown", "preexisting", "no_new_blockage"}
	slices.SortFunc(m.MemberScenarios, func(a, b MemberScenario) int {
		return cmp.Or(cmp.Compare(slices.Index(order, a.Verdict), slices.Index(order, b.Verdict)),
			cmp.Compare(b.Lost, a.Lost), cmp.Compare(b.Degraded, a.Degraded), cmp.Compare(a.Port, b.Port))
	})
	// Counts describe the worst individual case. Summing paths across
	// mutually exclusive cases would count the same attachment many times.
	worst := m.MemberScenarios[0]
	m.Verdict, m.Lost, m.Degraded, m.Unknown, m.Preexisting = worst.Verdict, worst.Lost, worst.Degraded, worst.Unknown, worst.Preexisting
	if len(m.Gaps) > 0 && (m.Verdict == "no_new_blockage" || m.Verdict == "preexisting") {
		m.Verdict = "unknown"
	}
	if m.Compare != "" && m.UnverifiedMembers == 0 {
		m.Comparison = "observed_unchanged"
		for _, s := range m.MemberScenarios {
			if s.Comparison == "observed_changed" {
				m.Comparison = s.Comparison
			}
			if s.Comparison == "unverified" || s.Comparison == "" {
				m.Comparison = "unverified"
				break
			}
		}
	}
	slices.Sort(m.Risks)
	slices.Sort(m.Gaps)
}
