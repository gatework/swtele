package overlay

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

// endpointSource selects all the producer rows for an address and its MACs,
// including leaf FDB rows which do not themselves contain an IP.
type endpointSource struct {
	snapshot Snapshot
	ips      map[netip.Addr][]string
	macs     map[string][]Binding
}

func endpointSources(snaps []Snapshot) []endpointSource {
	sources := make([]endpointSource, 0, len(snaps))
	for _, snapshot := range snaps {
		src := endpointSource{snapshot: snapshot, ips: map[netip.Addr][]string{}, macs: map[string][]Binding{}}
		for _, b := range snapshot.Bindings {
			src.macs[b.MAC] = append(src.macs[b.MAC], b)
			if b.IP.IsValid() && !slices.Contains(src.ips[b.IP.Unmap()], b.MAC) {
				src.ips[b.IP.Unmap()] = append(src.ips[b.IP.Unmap()], b.MAC)
			}
		}
		sources = append(sources, src)
	}
	return sources
}

func matchingSources(sources []endpointSource, ip netip.Addr) []Snapshot {
	var snaps []Snapshot
	for _, src := range sources {
		if len(src.ips[ip]) == 0 {
			continue
		}
		s := src.snapshot
		s.Bindings = nil
		for _, mac := range src.ips[ip] {
			s.Bindings = append(s.Bindings, src.macs[mac]...)
		}
		snaps = append(snaps, s)
	}
	return snaps
}

// EndpointObservations joins this ledger to the supplied verified publication.
func EndpointObservations(ctx context.Context, l *ledger.Ledger, g *topology.Graph, opts locate.Options, snaps []Snapshot) ([]locate.Sighting, error) {
	rows := locate.New(l, g, opts).Observations()
	if len(snaps) == 0 {
		return rows, nil
	}
	sources := endpointSources(snaps)
	skew := opts.MaxSkew
	attachAPs := APAttachments(l, g, skew)
	wired := map[netip.Addr][]int{}
	for i, s := range rows {
		wired[s.IP.Unmap()] = append(wired[s.IP.Unmap()], i)
	}
	addresses := map[netip.Addr]bool{}
	for _, src := range sources {
		for ip := range src.ips {
			addresses[ip] = true
		}
	}
	for _, ip := range slices.SortedFunc(maps.Keys(addresses), netip.Addr.Compare) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("overlay: resolve endpoint: %w", err)
		}
		subset := matchingSources(sources, ip)
		found := Locate(subset, ip, Scope{VRF: opts.VRF, VLAN: opts.VLAN}, skew)
		for _, group := range found.EndpointGroups() {
			m := group.Matches[0]
			mac, err := swtele.ParseMAC(m.MAC)
			if err != nil || mac.IsZero() || mac.Multicast() {
				continue
			}
			attachAPs(&group)
			if s := wiredObservation(rows, wired[ip], mac, &group); s != nil {
				enrichObservation(l, g, s, group, opts, skew)
				continue
			}
			if opts.Site != "" {
				continue
			}
			row := locate.Sighting{IP: ip, MAC: mac, VRF: m.VRF, VLAN: m.VLAN, Confidence: locate.Unknown}
			enrichObservation(l, g, &row, group, opts, skew)
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// Resolve a site-less observation only within one matching wired network.
// Conflicting ARP rows in that network keep separate keys. A matching MAC
// gains the controller evidence but never loses its ambiguity.
func wiredObservation(rows []locate.Sighting, indexes []int, mac swtele.MAC, group *Result) *locate.Sighting {
	b := group.Matches[0].Binding
	var candidates []*locate.Sighting
	for _, idx := range indexes {
		s := &rows[idx]
		if !sameNetwork(s.VRF, s.VLAN, b) {
			continue
		}
		if len(candidates) > 0 && (s.Site != candidates[0].Site || s.VLAN != candidates[0].VLAN) {
			group.Ambiguous = true
			return nil
		}
		candidates = append(candidates, s)
	}
	var matched *locate.Sighting
	for _, s := range candidates {
		if s.MAC != mac {
			s.Confidence, s.Level = locate.Ambiguous, string(locate.Ambiguous)
			group.Ambiguous = true
			continue
		}
		group.Ambiguous = group.Ambiguous || s.Confidence == locate.Ambiguous || len(s.Associations) > 0
		matched = s
	}
	return matched
}

// Wireless controllers can omit the VLAN. Such a row can corroborate
// a unique wired binding in its routing domain but cannot select a site.
func sameNetwork(vrf string, vlan int, b Binding) bool {
	return cmp.Or(vrf, "default") == cmp.Or(b.VRF, "default") && (vlan == 0 || b.VLAN == 0 || vlan == b.VLAN)
}

func enrichObservation(l *ledger.Ledger, g *topology.Graph, s *locate.Sighting, o Result, opts locate.Options, skew time.Duration) {
	if len(o.Matches) == 0 {
		return
	}
	wired := s.Location()
	d := Downstream(o, l, g, opts, skew)
	s.Level, _ = AttachmentLevel(&wired, &o, d, skew)
	if s.Level == string(locate.Ambiguous) {
		s.Confidence = locate.Ambiguous
	}
	for _, m := range o.Matches {
		if m.MAC != s.MAC.String() {
			continue
		}
		s.Associations = append(s.Associations, locate.Association{Source: m.Origin, Device: m.Device, At: m.At, AP: m.AP, SSID: m.SSID, VRF: m.VRF, VNI: m.VNI, Remote: m.Remote, Port: m.Port})
		if m.At.After(s.ObservedAt) && (s.Level == "wireless_ap" || s.Level == "vpc" || s.Mgmt == "" && len(s.Ports) == 0) {
			s.ObservedAt = m.At
		}
	}
}
