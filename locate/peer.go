package locate

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// PeerKind identifies the advertised equipment on the far side of a switch port.
type PeerKind string

const (
	// PeerUnknown means the advertisement did not establish an equipment type.
	PeerUnknown PeerKind = "unknown"
	// PeerAP identifies an access point by its advertised capability or model.
	PeerAP PeerKind = "access_point"
)

// Peer describes the downstream equipment seen by a switch through LLDP or CDP.
// Its identity and hardware capabilities do not establish a client association.
type Peer struct {
	Kind       PeerKind   `json:"kind"`
	Name       string     `json:"name,omitempty"`
	Port       string     `json:"port,omitempty"`
	Protocol   string     `json:"protocol,omitempty"`
	Model      string     `json:"model,omitempty"`
	Evidence   string     `json:"evidence,omitempty"`
	Mgmt       netip.Addr `json:"mgmt,omitzero"`
	ChassisID  string     `json:"chassis_id,omitempty"`
	ChassisMAC swtele.MAC `json:"chassis_mac,omitzero"`
}

// Owns reports whether the address matches the advertised management IP or
// chassis MAC. The management interface may have a MAC distinct from the chassis.
func (p Peer) Owns(ip netip.Addr, mac swtele.MAC) bool {
	return ip.IsValid() && p.Mgmt.Unmap() == ip.Unmap() || !mac.IsZero() && p.ChassisMAC == mac
}

// AccessPeer returns the single neighbor advertised at the established access port.
func (l Location) AccessPeer() (Peer, bool) {
	port, ok := l.Attachment()
	if !ok || len(port.Peers) != 1 {
		return Peer{}, false
	}
	return port.Peers[0], true
}

// Use the graph's membership index for both physical and aggregate ports.
// Multiple reports of the same peer do not indicate a shared medium.
func (x *Locator) portPeers(d *swtele.Device, port string) []Peer {
	var peers []Peer
	for link := range x.g.LinksOn(d, port) {
		if link.State != topology.Unmanaged {
			continue
		}
		p := advertisedPeer(link.Neighbor)
		if !slices.Contains(peers, p) {
			peers = append(peers, p)
		}
	}
	return peers
}

// Some H3C APs advertise only bridge and router capabilities. Accept a
// standalone vendor/model line in the platform or system description so an
// incidental reference in a switch description cannot identify it as an AP.
var h3cAPModel = regexp.MustCompile(`(?im)^[\t ]*(H3C[\t ]+WA[0-9]{4}[A-Z0-9]*(?:-[A-Z0-9]+)*)[\t \r]*$`)

func advertisedPeer(n swtele.Neighbor) Peer {
	p := Peer{
		Kind: PeerUnknown, Name: cmp.Or(n.System, n.ChassisID), Port: n.Port, Protocol: n.Protocol,
		Mgmt: n.MgmtAddr, ChassisID: n.ChassisID, ChassisMAC: n.ChassisMAC,
	}
	if model := h3cAPModel.FindStringSubmatch(n.Platform + "\n" + n.SysDesc); model != nil {
		p.Kind, p.Model, p.Evidence = PeerAP, model[1], "advertised_model"
	}
	for _, capability := range n.Capabilities {
		switch strings.ToLower(strings.TrimSpace(capability)) {
		case "wlan access point", "wireless access point", "wlan ap", "wlanaccesspoint":
			p.Kind, p.Evidence = PeerAP, "advertised_capability"
		case "w":
			if strings.EqualFold(n.Protocol, "lldp") {
				p.Kind, p.Evidence = PeerAP, "advertised_capability"
			}
		}
	}
	return p
}

// AdvertisesAP requires a recognized model or explicit wireless capability.
// A neighbor's display name alone does not identify an access point.
func AdvertisesAP(n swtele.Neighbor) bool { return advertisedPeer(n).Kind == PeerAP }
