package query

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// PeerLink is a reciprocal port pair whose far interface owns the peer address.
type PeerLink struct {
	LocalPort string     `json:"local_port"`
	Device    string     `json:"device"`
	Mgmt      netip.Addr `json:"mgmt"`
	Port      string     `json:"port"`
}

// RoutingPeer is a protocol observation and its corroborating physical links.
type RoutingPeer struct {
	swtele.Peer
	Device     string          `json:"device"`
	Mgmt       netip.Addr      `json:"mgmt"`
	Coverage   evidence.Status `json:"coverage"`
	ObservedAt time.Time       `json:"observed_at,omitzero"`
	Links      []PeerLink      `json:"links,omitempty"`
}

// RoutingPeers lists matching sessions. A protocol session can span many hops.
// Only a reported local interface and a matching far-end address on a reciprocal
// link establish which cable faces this peer.
func (c Context) RoutingPeers(devices []*swtele.Device, protocol swtele.Protocol, vrf string, skew time.Duration) []RoutingPeer {
	rows := make([]RoutingPeer, 0)
	for _, d := range devices {
		d = c.Ledger.ViewOf(d)
		for _, peer := range d.L3.Peers {
			if protocol != "" && peer.Proto != protocol {
				continue
			}
			peer.VRF = peerVRF(d, peer)
			if vrf != "" && cmp.Or(peer.VRF, "default") != vrf {
				continue
			}
			dim := peer.Dimension()
			r := RoutingPeer{Peer: peer, Device: d.Name(), Mgmt: d.Identity.Mgmt,
				Coverage: d.Coverage.Status(dim), ObservedAt: d.CollectedAt(dim)}
			r.Links = c.peerLinks(d, peer, skew)
			rows = append(rows, r)
		}
	}
	return rows
}

func (c Context) peerLinks(d *swtele.Device, peer swtele.Peer, skew time.Duration) []PeerLink {
	if c.Graph == nil || peer.Interface == "" || !peer.Address.IsValid() || peer.Address.IsUnspecified() {
		return nil
	}
	local := d.Interfaces.Get(peer.Interface)
	if local != nil && cmp.Or(local.VRF, "default") != cmp.Or(peer.VRF, "default") {
		return nil
	}
	var win observationWindow
	win, ok := win.evidence(skew, d, peer.Dimension(), swtele.DimNeighbors)
	if !ok {
		return nil
	}
	if local != nil && local.VRF != "" {
		win, ok = win.evidence(skew, d, swtele.DimAddresses)
		if !ok {
			return nil
		}
	}
	localAggregate := d.Aggregate(peer.Interface)
	if localAggregate != nil {
		win, ok = win.evidence(skew, d, swtele.DimAggregates)
		if !ok {
			return nil
		}
	}
	var links []PeerLink
	for l := range c.Graph.LinksOn(d, peer.Interface) {
		if l.State != topology.Confirmed || localAggregate != nil && !selectedPeerMember(localAggregate, l.A.Port) {
			continue
		}
		remote, ok := win.evidence(skew, l.B.Device, swtele.DimNeighbors, swtele.DimAddresses)
		if !ok {
			continue
		}
		far := l.B.Device.Interfaces.Get(l.B.Port)
		if far == nil {
			continue
		}
		if far.Aggregate != "" {
			if _, ok := remote.evidence(skew, l.B.Device, swtele.DimAggregates); !ok || !selectedPeerMember(l.B.Device.Aggregate(far.Aggregate), far.Name) {
				continue
			}
			far = l.B.Device.Interfaces.Get(far.Aggregate)
		}
		if far == nil || !slices.ContainsFunc(far.Addresses, func(a swtele.IfAddr) bool {
			return a.Prefix.Addr() == peer.Address
		}) {
			continue
		}
		links = append(links, PeerLink{LocalPort: l.A.Port, Device: l.B.Device.Name(), Mgmt: l.B.Device.Identity.Mgmt, Port: l.B.Port})
	}
	return links
}

func selectedPeerMember(group *swtele.Aggregate, port string) bool {
	return group != nil && slices.ContainsFunc(group.Members, func(m swtele.AggMember) bool {
		return m.Selected && swtele.InterfaceKey(m.Port) == swtele.InterfaceKey(port)
	})
}

// PeerTableEvidence identifies whether a device reported a requested protocol and VRF.
type PeerTableEvidence struct {
	Device     string             `json:"device"`
	Mgmt       netip.Addr         `json:"mgmt"`
	Dimension  evidence.Dimension `json:"dimension"`
	VRF        string             `json:"vrf,omitempty"`
	Coverage   evidence.Status    `json:"coverage"`
	ObservedAt time.Time          `json:"observed_at,omitzero"`
}

// PeerTables scopes the protocol coverage to an explicitly observed VRF. The
// device-wide receipt still explains acquisition failures when no rows exist.
func PeerTables(devices []*swtele.Device, dims []evidence.Dimension, vrf string) []PeerTableEvidence {
	var tables []PeerTableEvidence
	for _, dev := range devices {
		for _, dim := range dims {
			row := PeerTableEvidence{Device: dev.Name(), Mgmt: dev.Identity.Mgmt, Dimension: dim, VRF: vrf,
				Coverage: dev.Coverage.Status(dim), ObservedAt: dev.CollectedAt(dim)}
			// Only a complete response can rule out the requested scope.
			if vrf != "" && row.Coverage.Complete() && !observedPeerTable(dev, dim, vrf) {
				row.Coverage, row.ObservedAt = evidence.StatusNotRequested, time.Time{}
			}
			tables = append(tables, row)
		}
	}
	return tables
}

func observedPeerTable(dev *swtele.Device, dim evidence.Dimension, vrf string) bool {
	for _, t := range dev.L3.PeerTables {
		if evidence.Dimension(t.Proto) == dim && cmp.Or(t.VRF, "default") == vrf {
			return true
		}
	}
	for _, p := range dev.L3.Peers {
		if p.Dimension() == dim && cmp.Or(peerVRF(dev, p), "default") == vrf {
			return true
		}
	}
	return false
}

func peerVRF(d *swtele.Device, p swtele.Peer) string {
	if local := d.Interfaces.Get(p.Interface); local != nil && p.VRF == "" {
		return local.VRF
	}
	return p.VRF
}
