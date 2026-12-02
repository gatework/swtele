package overlay

import (
	"context"
	"fmt"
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
	wired := map[netip.Addr]int{}
	for _, s := range rows {
		wired[s.IP]++
	}
	for i := range rows {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("overlay: resolve endpoint: %w", err)
		}
		s := &rows[i]
		if wired[s.IP] != 1 {
			continue
		}
		if subset := matchingSources(sources, s.IP); len(subset) > 0 {
			found := Locate(subset, s.IP, Scope{}, skew)
			attachAPs(&found)
			enrichObservation(l, g, s, found, opts, skew)
		}
	}
	for _, ip := range unboundAddresses(sources, wired) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("overlay: resolve external endpoint: %w", err)
		}
		subset := matchingSources(sources, ip)
		found := Locate(subset, ip, Scope{}, skew)
		for _, group := range found.EndpointGroups() {
			m := group.Matches[0]
			mac, err := swtele.ParseMAC(m.MAC)
			if err != nil || mac.IsZero() || mac.Multicast() {
				continue
			}
			attachAPs(&group)
			row := locate.Sighting{IP: ip, MAC: mac, VRF: m.VRF, VLAN: m.VLAN, Confidence: locate.Unknown}
			enrichObservation(l, g, &row, group, opts, skew)
			if group.Ambiguous {
				row.Confidence = locate.Ambiguous
			}
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func unboundAddresses(sources []endpointSource, wired map[netip.Addr]int) []netip.Addr {
	var extra []netip.Addr
	for _, src := range sources {
		for ip := range src.ips {
			if wired[ip] == 0 {
				wired[ip]++
				extra = append(extra, ip)
			}
		}
	}
	slices.SortFunc(extra, netip.Addr.Compare)
	return extra
}

func enrichObservation(l *ledger.Ledger, g *topology.Graph, s *locate.Sighting, o Result, opts locate.Options, skew time.Duration) {
	if len(o.Matches) == 0 {
		return
	}
	wired := s.Location()
	d := Downstream(o, l, g, opts, skew)
	s.Level, _ = AttachmentLevel(&wired, &o, d, skew)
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
