package clidoc

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

// RouteTable starts a table for one observed address family. Run stamps it with this response's
// sample time and final parse status once every line has been accounted for.
func RouteTable(vrf, family string) swtele.ForwardingTable {
	if vrf == "default" {
		vrf = ""
	}
	return swtele.ForwardingTable{Family: family, VRF: vrf, Entries: []swtele.ForwardingEntry{}}
}

// IPv4Network reads an IPv4 network prefix. A noncanonical address in a
// route column is format drift and cannot safely prove coverage.
func IPv4Network(text string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(text)
	return p, err == nil && p.Addr().Is4() && p == p.Masked()
}

func checkRouteTables(d *Doc, tables []swtele.ForwardingTable) {
	if len(tables) == 0 {
		d.Issue("missing_route_table", nil)
	}
	seen := map[[2]string]bool{}
	for _, t := range tables {
		k := [2]string{t.VRF, t.Family}
		if seen[k] {
			d.Issue("duplicate_route_table", nil)
		}
		seen[k] = true
	}
}

// Several supported commands can include the default VRF. Preserve the newest
// observation of each complete table identity across independent commands.
func recordRouteTables(dev *swtele.Device, before int, at time.Time, status evidence.Status) {
	tables := dev.L3.Forwarding[:before]
	for _, t := range dev.L3.Forwarding[before:] {
		t.ObservedAt, t.Coverage = at.UTC(), status
		i := slices.IndexFunc(tables, func(old swtele.ForwardingTable) bool { return old.VRF == t.VRF && old.Family == t.Family })
		switch {
		case i < 0:
			tables = append(tables, t)
		case preferRouteTable(t, tables[i]):
			tables[i] = t
		}
	}
	dev.L3.Forwarding = tables
}

// Complete installation evidence takes precedence when the same capture also
// contains a routing information base. Across equal sources the newer answer wins.
func preferRouteTable(next, old swtele.ForwardingTable) bool {
	nf, of := next.Source() == "fib" && next.Coverage.Complete(), old.Source() == "fib" && old.Coverage.Complete()
	if nf != of {
		return nf
	}
	return !next.ObservedAt.Before(old.ObservedAt)
}

// RoutePreferenceMetric parses a vendor's explicit [preference/metric] pair.
func RoutePreferenceMetric(pair string, hop *swtele.NextHop) bool {
	p, m, ok := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(pair, "["), "]"), "/")
	if !ok {
		return false
	}
	hop.Preference, hop.Metric = Uint(p), Uint(m)
	return hop.Preference.OK && hop.Metric.OK
}

func recordLookup(dev *swtele.Device, at time.Time, status evidence.Status) {
	i := len(dev.L3.Lookups) - 1
	obs := dev.L3.Lookups[i]
	dev.L3.Lookups = dev.L3.Lookups[:i]
	obs.ObservedAt, obs.Coverage = at.UTC(), status
	dev.L3.RecordLookup(obs)
}

// RouteDistinguisher validates the numeric or IPv4 administrator and assigned number.
func RouteDistinguisher(text string) (string, bool) {
	if text == "--" || text == "-" || text == "<not set>" {
		return "", true
	}
	admin, value, ok := strings.Cut(text, ":")
	if !ok {
		return "", false
	}
	bits := 32
	if addr, err := netip.ParseAddr(admin); err == nil && addr.Is4() {
		bits = 16
	} else {
		n, err := strconv.ParseUint(admin, 10, 32)
		if err != nil {
			return "", false
		}
		if n > 65535 {
			bits = 16
		}
	}
	_, err := strconv.ParseUint(value, 10, bits)
	return text, err == nil
}
