package query

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set/ipset"

	"github.com/gatework/swtele"
)

// RoutePrefixRow describes one device/VRF table for a CIDR lookup. The covering
// route is the most specific route for the whole CIDR before any exceptions.
// MoreSpecificCoverage measures the union of the listed exceptions alone.
type RoutePrefixRow struct {
	Destination          netip.Prefix       `json:"destination"`
	Device               string             `json:"device"`
	Mgmt                 netip.Addr         `json:"mgmt"`
	VRF                  string             `json:"vrf,omitempty"`
	Coverage             evidence.Status    `json:"coverage"`
	ObservedAt           time.Time          `json:"observed_at,omitzero"`
	Source               string             `json:"source,omitempty"`
	Status               string             `json:"status"`
	Reason               string             `json:"reason,omitempty"`
	Covering             *RoutePrefixEntry  `json:"covering,omitempty"`
	MoreSpecific         []RoutePrefixEntry `json:"more_specific,omitempty"`
	MoreSpecificCoverage string             `json:"more_specific_coverage,omitempty"`
	Gateways             []SubnetGateway    `json:"gateways,omitempty"`
}

// RoutePrefixEntry groups all selected choices for a single observed prefix.
type RoutePrefixEntry struct {
	Prefix    netip.Prefix        `json:"prefix"`
	Selection string              `json:"selection,omitempty"`
	Choices   []RoutePrefixChoice `json:"choices"`
}

// RoutePrefixChoice retains the observed forwarding action. A connected route
// describes a link, so a prefix lookup does not infer a host-level ARP binding.
type RoutePrefixChoice struct {
	Publisher     *RoutePublisher `json:"publisher,omitempty"`
	Protocol      swtele.Protocol `json:"protocol,omitempty"`
	NextHop       swtele.NextHop  `json:"next_hop"`
	Resolution    []RouteLookup   `json:"resolution,omitempty"`
	LogicalPort   string          `json:"logical_port,omitempty"`
	Status        string          `json:"status,omitempty"`
	Reason        string          `json:"reason,omitempty"`
	Egress        *RouteEgress    `json:"egress,omitempty"`
	PhysicalPorts []RoutePort     `json:"physical_ports,omitempty"`
}

// RoutePrefixes compares whole network prefixes in each requested VRF. A /32
// or /128 is a one-address range and has no more-specific network inside it.
func (c Context) RoutePrefixes(devices []*swtele.Device, destination netip.Prefix, vrf string, skew time.Duration) []RoutePrefixRow {
	target := swtele.CanonicalRoutePrefix(destination)
	if !target.IsValid() {
		return nil
	}
	family := swtele.RouteFamily(target.Addr())
	var rows []RoutePrefixRow
	for _, d := range devices {
		d = c.Ledger.ViewOf(d)
		rq := routeQuery{ctx: c, device: d, family: family, skew: skew}
		for _, scope := range routeTables(d, family, vrf) {
			row := RoutePrefixRow{Destination: target, Device: d.Name(), Mgmt: d.Identity.Mgmt, VRF: scope.vrf}
			rq.matchPrefix(&row, scope.table)
			rows = append(rows, row)
		}
	}
	return rows
}

func (r *routeQuery) matchPrefix(row *RoutePrefixRow, t *swtele.ForwardingTable) {
	if t == nil || !t.Coverage.Complete() || t.ObservedAt.IsZero() {
		// Preserve the host lookup's missing-table and coverage diagnostics.
		m := lookupRoute(r.device, t, row.Destination.Addr(), observationWindow{}, r.skew)
		row.Coverage, row.ObservedAt, row.Status, row.Reason = m.coverage, m.observedAt, m.status, m.reason
		return
	}
	row.Coverage, row.ObservedAt = t.Coverage, t.ObservedAt
	cover, more, source := t.MatchPrefix(row.Destination)
	row.Source = source
	row.MoreSpecific = groupRoutePrefixes(more)
	row.MoreSpecificCoverage = subprefixCoverage(row.Destination, row.MoreSpecific)
	switch {
	case len(cover) > 0:
		e := RoutePrefixEntry{Prefix: cover[0].Prefix.Masked(), Selection: swtele.RouteSelection(cover)}
		win := observationWindow{row.ObservedAt, row.ObservedAt}
		for _, entry := range cover {
			for _, hop := range entry.NextHops {
				choice := RoutePrefixChoice{Protocol: entry.Protocol, NextHop: hop}
				if e.Selection == "" {
					choice.Publisher = r.publisher(row.VRF, entry.Protocol, hop, win)
				}
				if hop.Action == "recursive" {
					e.Choices = r.appendRecursiveChoices(e.Choices, choice, row.VRF, win)
				} else {
					r.prefixEgress(row.VRF, &choice, win)
					e.Choices = append(e.Choices, choice)
				}
			}
		}
		row.Covering = &e
		row.Gateways = r.subnetGateways(t, row.Destination, row.Covering, row.Source, win)
		row.Status = "covering"
		if e.Prefix == row.Destination {
			row.Status = "exact"
		}
	case len(more) > 0:
		row.Status = "more_specific"
	default:
		row.Status = "no_match"
	}
}

// A prefix has no single host destination. Seed the parent VRF with an
// unset address, then follow only the explicitly reported next-hop address.
// The host resolver preserves recursive ECMP, observation windows and loops.
func (r *routeQuery) appendRecursiveChoices(choices []RoutePrefixChoice, choice RoutePrefixChoice, vrf string, win observationWindow) []RoutePrefixChoice {
	n := choice.NextHop
	r.rows = r.rows[:0]
	r.resolve(cmp.Or(n.VRF, vrf), n.Address, RouteRow{}, []routeKey{{vrf: vrf}}, win)
	for _, branch := range r.rows {
		resolved := choice
		resolved.Resolution, resolved.LogicalPort = branch.Resolution, branch.LogicalPort
		resolved.PhysicalPorts, resolved.Egress = branch.PhysicalPorts, branch.Egress
		resolved.Status, resolved.Reason = branch.Status, branch.Reason
		choices = append(choices, resolved)
	}
	return choices
}

func (r *routeQuery) prefixEgress(vrf string, choice *RoutePrefixChoice, win observationWindow) {
	n := choice.NextHop
	vrf = cmp.Or(n.VRF, vrf)
	switch n.Action {
	case "via":
		if n.Address.IsValid() && n.Interface != "" {
			choice.LogicalPort = n.Interface
			choice.PhysicalPorts, _ = r.egress(vrf, n.Address, n.Interface, win)
			choice.Egress = r.egressEvidence(vrf, n.Interface, n.Address, win, choice.PhysicalPorts)
		}
	case "local", "connected":
		if n.Interface != "" {
			choice.LogicalPort = n.Interface
			choice.Egress = r.egressEvidence(vrf, n.Interface, netip.Addr{}, win, nil)
		}
	}
}

func groupRoutePrefixes(entries []swtele.ForwardingEntry) []RoutePrefixEntry {
	index := make(map[netip.Prefix]int, len(entries))
	var grouped []RoutePrefixEntry
	// Native tables already contain the device's verdict. Only a supplied
	// candidate set needs its comparable paths kept together for classification.
	candidates := make(map[netip.Prefix][]swtele.ForwardingEntry)
	for _, e := range entries {
		p := e.Prefix.Masked()
		i, found := index[p]
		if !found {
			i = len(grouped)
			index[p] = i
			grouped = append(grouped, RoutePrefixEntry{Prefix: p})
		}
		for _, hop := range e.NextHops {
			grouped[i].Choices = append(grouped[i].Choices, RoutePrefixChoice{Protocol: e.Protocol, NextHop: hop})
		}
		if e.PendingSelection() {
			candidates[p] = append(candidates[p], e)
		}
	}
	for p, routes := range candidates {
		grouped[index[p]].Selection = swtele.RouteSelection(routes)
	}
	// Sort distinct prefixes after grouping so ECMP retains device order.
	slices.SortFunc(grouped, func(a, b RoutePrefixEntry) int {
		return cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()))
	})
	return grouped
}

// The children are sorted by first address. Advance across overlapping or
// adjacent ranges until a gap or the end of the target, including IPv6 /0.
func subprefixCoverage(target netip.Prefix, children []RoutePrefixEntry) string {
	if len(children) == 0 {
		return "none"
	}
	block, err := ipset.RangeOfPrefix(target)
	if err != nil {
		return "none"
	}
	next, last := block.From(), block.To()
	for _, e := range children {
		if next.Less(e.Prefix.Addr()) {
			return "partial"
		}
		child, err := ipset.RangeOfPrefix(e.Prefix)
		if err != nil {
			return "partial"
		}
		end := child.To()
		if end == last {
			return "full"
		}
		if !end.Less(next) {
			next = end.Next()
		}
	}
	return "partial"
}
