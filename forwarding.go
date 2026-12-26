package swtele

import (
	"cmp"
	"net/netip"
)

// RouteFamily returns the address family used by runtime routing tables.
// Scoped and IPv4-mapped IPv6 addresses need normalization by the caller.
func RouteFamily(ip netip.Addr) string {
	switch {
	case ip.Is4():
		return "ipv4"
	case ip.Is6() && !ip.Is4In6() && ip.Zone() == "":
		return "ipv6"
	default:
		return ""
	}
}

// Table returns the observed table for one VRF and address family.
func (r *Routing) Table(vrf, family string) *ForwardingTable {
	for i := range r.Forwarding {
		t := &r.Forwarding[i]
		if cmp.Or(t.VRF, "default") == cmp.Or(vrf, "default") && t.Family == family {
			return t
		}
	}
	return nil
}

// CanonicalRoutePrefix masks host bits and translates IPv4-mapped prefixes
// wholly inside ::ffff:0:0/96 to their IPv4 equivalents. Shorter mapped
// prefixes span both address spaces and cannot select one routing family.
func CanonicalRoutePrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return netip.Prefix{}
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// LongestMatch returns the selected paths at the most specific matching prefix.
// RouteSelection distinguishes a candidate election from a device verdict.
// Incomplete coverage or an incompatible address family yields no verdict.
func (t *ForwardingTable) LongestMatch(target netip.Addr) ([]ForwardingEntry, string) {
	target = target.Unmap()
	if target.Zone() != "" {
		return nil, ""
	}
	cover, _, source := t.MatchPrefix(netip.PrefixFrom(target, target.BitLen()))
	return cover, source
}

// Source identifies the authoritative entries using evidence from the whole table.
func (t *ForwardingTable) Source() string {
	if source := cmp.Or(t.IndexedSource, t.ObservedSource); source != "" {
		return source
	}
	for _, e := range t.Entries {
		if e.Installed.OK {
			return "fib"
		}
	}
	return "rib"
}

// Eligible reports whether the entry belongs to the table's chosen source.
func (e ForwardingEntry) Eligible(source string) bool {
	if source == "fib" {
		return e.Installed.Or(false)
	}
	return source == "rib" && (e.Selected.Or(false) || e.PendingSelection())
}

// PendingSelection distinguishes an explicit RIB alternative from actual
// device selection. Neither an omitted nor a negative verdict creates one.
func (e ForwardingEntry) PendingSelection() bool {
	return e.Candidate && !e.Installed.OK && !e.Selected.OK
}

// MatchPrefix selects paths at the longest prefix covering the entire target
// and independently at each prefix strictly inside it. Installation evidence
// selects FIB semantics for the whole table. In a RIB, reported selections
// take precedence over computed candidates for the same prefix.
func (t *ForwardingTable) MatchPrefix(target netip.Prefix) (cover, more []ForwardingEntry, source string) {
	target = CanonicalRoutePrefix(target)
	if !target.IsValid() || !t.Coverage.Complete() || RouteFamily(target.Addr()) != t.Family {
		return nil, nil, ""
	}
	source = cmp.Or(t.IndexedSource, t.ObservedSource, "rib")
	bits := -1
	var candidates bool
	for _, e := range t.Entries {
		// The first installation flag changes the source for the entire table,
		// including routes encountered before this entry.
		if e.Installed.OK && source == "rib" {
			source, cover, more, bits = "fib", cover[:0], more[:0], -1
		}
		if !e.Eligible(source) {
			continue
		}
		candidates = candidates || e.PendingSelection()
		n := e.Prefix.Bits()
		if n > target.Bits() {
			if target.Contains(e.Prefix.Addr()) {
				more = append(more, e)
			}
			continue
		}
		if n < bits || !e.Prefix.Contains(target.Addr()) {
			continue
		}
		if n > bits {
			bits, cover = n, cover[:0]
		}
		cover = append(cover, e)
	}
	if candidates && source == "rib" {
		cover, more = selectPrefixCandidates(cover), selectChildCandidates(more)
	}
	return cover, more, source
}
