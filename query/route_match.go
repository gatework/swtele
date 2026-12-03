package query

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
)

// RouteMatches contains the focused decisions and the VRFs seen in the selection.
// Rows retain all branches of each winning device's actual longest match.
type RouteMatches struct {
	Lookups     []DeviceLookup
	Gateways    []EndpointGateway
	Destination netip.Addr
	Scopes      []RouteScopeMatch
	Rows        []RouteRow
	// FleetSummary compares observed routes, grouping their reporting devices in the CLI.
	FleetSummary bool
}

// RouteScopeMatch groups independent tables with the same VRF name. Interfaces
// own the exact destination. Prefix is set when the selected tables agree.
type RouteScopeMatch struct {
	VRF        string
	Prefix     netip.Prefix
	Interfaces []RouteOwner
	Devices    []RouteDeviceMatch
	// Attachments describe the covering connected subnet, even when a host route wins LPM.
	Attachments    []SubnetAttachment
	SubnetGateways []netip.Addr
	NoMatch        int
	Unavailable    int
	// Deferred marks an observed VRF skipped because the destination belongs
	// to interfaces in another VRF. Its tables have no lookup verdict here.
	Deferred bool
}

// RouteDeviceMatch keeps parallel next hops and unresolved branches together.
type RouteDeviceMatch struct {
	Device  string
	Mgmt    netip.Addr
	Choices []RouteRow
}

type routeCandidate struct {
	device *swtele.Device
	match  routeMatch
}

type routeFocus struct {
	RouteScopeMatch
	candidates []routeCandidate
	priority   int
}

// MatchRoutes resolves exact interface owners first. Without one, it compares
// each table's actual decision within its VRF. Only winning tables require
// recursive egress and neighbor resolution.
func (c Context) MatchRoutes(devices []*swtele.Device, ip netip.Addr, vrf string, skew time.Duration) RouteMatches {
	ip = ip.Unmap()
	family := swtele.RouteFamily(ip)
	scopes := make(map[string]*routeFocus)
	scope := func(name string) *routeFocus {
		if scopes[name] == nil {
			scopes[name] = &routeFocus{RouteScopeMatch: RouteScopeMatch{VRF: name}}
		}
		return scopes[name]
	}
	selected := make(map[netip.Addr]bool, len(devices))
	for _, d := range devices {
		selected[d.Identity.Mgmt] = true
	}
	result := RouteMatches{Destination: ip}
	owners := make(map[netip.Addr]map[string]time.Time)
	for _, owner := range c.routeAddressOwners(ip, vrf, observationWindow{}, skew) {
		if !selected[owner.Mgmt] {
			continue
		}
		s := scope(owner.VRF)
		s.Interfaces = append(s.Interfaces, owner)
		result.Gateways = append(result.Gateways, c.endpointGateways(owner, skew)...)
		if owners[owner.Mgmt] == nil {
			owners[owner.Mgmt] = make(map[string]time.Time)
		}
		owners[owner.Mgmt][owner.VRF] = owner.ObservedAt
	}
	exact := len(owners) != 0
	for _, device := range devices {
		d := c.Ledger.ViewOf(device)
		scopedOwners := owners[d.Identity.Mgmt]
		for _, obs := range d.L3.LookupObservations(ip, vrf) {
			result.Lookups = append(result.Lookups, DeviceLookup{d.Name(), d.Identity.Mgmt, obs})
		}
		for _, table := range hostRouteTables(d, family, vrf, ip) {
			s := scope(table.vrf)
			at, owned := scopedOwners[table.vrf]
			if exact && !owned {
				continue
			}
			s.consider(d, lookupHostRoute(d, table, ip, observationWindow{at, at}, skew), owned)
			delete(scopedOwners, table.vrf)
		}
		// The interface observation is still meaningful when this device
		// supplied no forwarding table for its interface's VRF.
		for name := range scopedOwners {
			scope(name).consider(d, lookupRoute(d, nil, ip, observationWindow{}, skew), true)
		}
	}
	ordered := slices.Collect(maps.Values(scopes))
	for _, s := range ordered {
		s.Deferred = exact && len(s.Interfaces) == 0
		s.resolve(c, family, ip, skew)
	}
	slices.SortFunc(ordered, func(a, b *routeFocus) int {
		return cmp.Or(cmp.Compare(a.rank(), b.rank()), cmp.Compare(b.Prefix.Bits(), a.Prefix.Bits()), cmp.Compare(a.priority, b.priority), cmp.Compare(a.VRF, b.VRF))
	})
	for _, s := range ordered {
		result.Scopes = append(result.Scopes, s.RouteScopeMatch)
		for _, d := range s.Devices {
			result.Rows = append(result.Rows, d.Choices...)
		}
	}
	return result
}

func (s *routeFocus) consider(d *swtele.Device, m routeMatch, owned bool) {
	switch m.status {
	case "no_match":
		s.NoMatch++
	case "unavailable":
		s.Unavailable++
	}
	if owned {
		s.candidates = append(s.candidates, routeCandidate{d, m})
		return
	}
	if len(m.entries) == 0 {
		return
	}
	p := m.entries[0].Prefix
	rank := matchPriority(m.entries)
	if len(s.candidates) != 0 {
		// These are independent routers. Prefer a more specific answer for
		// display, then a direct one. Distances only apply inside one table.
		order := cmp.Or(cmp.Compare(s.Prefix.Bits(), p.Bits()), cmp.Compare(rank, s.priority))
		if order > 0 {
			return
		}
		if order < 0 {
			s.candidates = s.candidates[:0]
		}
	}
	s.Prefix, s.priority = p, rank
	s.candidates = append(s.candidates, routeCandidate{d, m})
}

func matchPriority(entries []swtele.ForwardingEntry) int {
	priority := 0
	if entries[0].PendingSelection() {
		// At the same length an observed decision is the stronger example.
		priority = 2
	}
	if !slices.ContainsFunc(entries, swtele.ForwardingEntry.Direct) {
		priority++
	}
	return priority
}

func (s *routeFocus) resolve(c Context, family string, ip netip.Addr, skew time.Duration) {
	slices.SortFunc(s.candidates, func(a, b routeCandidate) int { return a.device.Identity.Mgmt.Compare(b.device.Identity.Mgmt) })
	for i, candidate := range s.candidates {
		d := candidate.device
		r := routeQuery{ctx: c, device: d, family: family, skew: skew}
		r.follow(s.VRF, ip, r.row(ip, s.VRF), nil, candidate.match)
		s.Devices = append(s.Devices, RouteDeviceMatch{Device: d.Name(), Mgmt: d.Identity.Mgmt, Choices: r.rows})
		if len(s.Interfaces) != 0 {
			var p netip.Prefix
			if len(candidate.match.entries) > 0 {
				p = candidate.match.entries[0].Prefix
			}
			if i == 0 {
				s.Prefix = p
			} else if p != s.Prefix {
				s.Prefix = netip.Prefix{}
			}
		}
	}
}

func (s *routeFocus) rank() int {
	switch {
	case len(s.Interfaces) > 0:
		return 0
	case s.Prefix.IsValid():
		return 1
	default:
		return 4
	}
}
