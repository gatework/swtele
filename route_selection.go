package swtele

import (
	"net/netip"
	"slices"
	"strings"
)

// Selection describes a decision inferred from explicitly supplied RIB
// candidates. Actual installed or selected paths retain their native verdict.
const (
	SelectionCandidate    = "candidate"
	SelectionEqualCost    = "equal_cost"
	SelectionIncomparable = "incomparable"
)

// Direct identifies a directly attached or local route, including old records
// with only a forwarding action. An interface-only static route stays static.
func (e ForwardingEntry) Direct() bool {
	switch strings.ToLower(string(e.Protocol)) {
	case "connected", "direct", "local":
		return true
	case "":
		return len(e.NextHops) != 0 && !slices.ContainsFunc(e.NextHops, func(n NextHop) bool {
			return n.Action != "connected" && n.Action != "local"
		})
	default:
		return false
	}
}

type metricClass struct {
	protocol Protocol
	variant  string
}

// Unlike an IGP cost, BGP MED is only one attribute in its best-path
// decision and may come from unrelated neighboring ASes. A route code also
// distinguishes, for example, OSPF intra-area, external type 1 and type 2.
func comparableMetric(protocol Protocol, n NextHop) (metricClass, bool) {
	c := metricClass{protocol, n.Reported.Protocol}
	switch strings.ToLower(string(protocol)) {
	case "ospf", "ospfv3", "isis", "is-is", "rip", "ripng", "eigrp", "static", "connected", "direct", "local":
		return c, n.Preference.OK && n.Metric.OK
	default:
		return c, false
	}
}

// For an OSPF type-2 external route the displayed external metric is only
// the first cost. Equal external metrics can still have different internal
// costs to the advertising router or forwarding address (RFC 2328 §16.4).
func (c metricClass) confirmsEqualCost() bool {
	if !strings.EqualFold(string(c.protocol), "ospf") && !strings.EqualFold(string(c.protocol), "ospfv3") {
		return true
	}
	switch strings.ToUpper(c.variant) {
	case "O E2", "OE2", "E2", "O N2", "ON2", "N2", "O_ASE2", "O_NSSA2":
		return false
	default:
		return true
	}
}

func lesser(current Opt[uint64], n Opt[uint64]) Opt[uint64] {
	if n.OK && (!current.OK || n.V < current.V) {
		return n
	}
	return current
}

type candidateCosts struct {
	preference Opt[uint64]
	metrics    map[metricClass]uint64
}

func costsFor(entries []ForwardingEntry) candidateCosts {
	var costs candidateCosts
	for _, e := range entries {
		for _, n := range e.NextHops {
			costs.preference = lesser(costs.preference, n.Preference)
		}
	}
	costs.metrics = make(map[metricClass]uint64)
	for _, e := range entries {
		for _, n := range e.NextHops {
			key, ok := comparableMetric(e.Protocol, n)
			if !ok || n.Preference != costs.preference {
				continue
			}
			if m, found := costs.metrics[key]; !found || n.Metric.V < m {
				costs.metrics[key] = n.Metric.V
			}
		}
	}
	return costs
}

func (costs candidateCosts) loses(protocol Protocol, n NextHop) bool {
	if n.Preference.OK && n.Preference.V > costs.preference.V {
		return true
	}
	key, ok := comparableMetric(protocol, n)
	return ok && n.Metric.V > costs.metrics[key]
}

// The incoming slice contains eligible entries at exactly one prefix. Device
// decisions override the software election, including reported unequal-cost paths.
func selectPrefixCandidates(entries []ForwardingEntry) []ForwardingEntry {
	if !slices.ContainsFunc(entries, ForwardingEntry.PendingSelection) {
		return entries
	}
	if slices.ContainsFunc(entries, func(e ForwardingEntry) bool { return !e.PendingSelection() }) {
		return slices.DeleteFunc(entries, ForwardingEntry.PendingSelection)
	}
	if slices.ContainsFunc(entries, ForwardingEntry.Direct) {
		entries = slices.DeleteFunc(entries, func(e ForwardingEntry) bool { return !e.Direct() })
	}
	if len(entries) == 1 && len(entries[0].NextHops) <= 1 {
		return entries
	}
	costs := costsFor(entries)
	for i, e := range entries {
		loses := func(n NextHop) bool { return costs.loses(e.Protocol, n) }
		if slices.ContainsFunc(e.NextHops, loses) {
			// Entries are shallow copies. Preserve the archived table's paths.
			entries[i].NextHops = slices.DeleteFunc(slices.Clone(e.NextHops), loses)
		}
	}
	return slices.DeleteFunc(entries, func(e ForwardingEntry) bool { return len(e.NextHops) == 0 })
}

func selectChildCandidates(children []ForwardingEntry) []ForwardingEntry {
	if !slices.ContainsFunc(children, ForwardingEntry.PendingSelection) {
		return children
	}
	groups := make(map[netip.Prefix][]ForwardingEntry)
	var order []netip.Prefix
	for _, entry := range children {
		p := entry.Prefix.Masked()
		if _, ok := groups[p]; !ok {
			order = append(order, p)
		}
		groups[p] = append(groups[p], entry)
	}
	var winners []ForwardingEntry
	for _, p := range order {
		winners = append(winners, selectPrefixCandidates(groups[p])...)
	}
	return winners
}

// RouteSelection classifies paths remaining at one prefix after the election.
// Empty means the device supplied the verdict. Equal cost requires agreement
// on the protocol, comparable route type, administrative distance and metric.
func RouteSelection(entries []ForwardingEntry) string {
	if len(entries) == 0 || !entries[0].PendingSelection() {
		return ""
	}
	var first NextHop
	var reference metricClass
	count, equal, distinct := 0, true, false
	for _, e := range entries {
		for _, n := range e.NextHops {
			key, ok := comparableMetric(e.Protocol, n)
			if count == 0 {
				first, reference = n, key
			}
			distinct = distinct || n.Address != first.Address || InterfaceKey(n.Interface) != InterfaceKey(first.Interface) || n.VRF != first.VRF
			equal = equal && ok && key == reference && n.Preference == first.Preference && n.Metric == first.Metric
			switch n.Action {
			case "via", "recursive", "connected", "encap":
			default:
				equal = false
			}
			count++
		}
	}
	switch {
	case count <= 1:
		return SelectionCandidate
	case equal && distinct && reference.confirmsEqualCost():
		return SelectionEqualCost
	default:
		return SelectionIncomparable
	}
}
