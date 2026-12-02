package locate

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// VPCCandidate explains why two independently learned ports could be one
// logical attachment. Configuration describes intent even when the peer link
// or a member is down. Fabric observations establish operational dual homing.
type VPCCandidate struct {
	Domain         string      `json:"domain"`
	ID             string      `json:"id"`
	Members        []VPCMember `json:"members"`
	SharedLoopback netip.Addr  `json:"shared_loopback,omitzero"`
	PeerLink       bool        `json:"reciprocal_peer_link,omitempty"`
}

// VPCMember records the forwarding port and the age of its configuration.
type VPCMember struct {
	Device       string    `json:"device"`
	Mgmt         string    `json:"mgmt"`
	Interface    string    `json:"interface"`
	ConfiguredAt time.Time `json:"configured_at"`
}

func (x *Locator) vpcCandidate(loc *Location) *VPCCandidate {
	if len(loc.Access) != 2 || len(loc.Candidates) != 0 {
		return nil
	}
	p, q := loc.Access[0], loc.Access[1]
	if p.Mgmt == q.Mgmt || p.VLAN == 0 || p.VLAN != q.VLAN {
		return nil
	}
	if x.options.MaxSkew > 0 && !sameWindow(p.ObservedAt, q.ObservedAt, x.options.MaxSkew) {
		return nil
	}
	a, b := x.l.Device(p.Mgmt), x.l.Device(q.Mgmt)
	id := configuredVPC(a, p)
	if id == "" || configuredVPC(b, q) != id || a.Config.VPCDomain != b.Config.VPCDomain || a.Identity.Site != b.Identity.Site {
		return nil
	}
	// Domain and member IDs can be reused by unrelated pairs. A common
	// loopback host address or reciprocal peer-link adjacency corroborates
	// the pairing. The loopback alone does not identify an NVE source.
	shared := sharedLoopback(a.Config, b.Config)
	peer := x.reciprocalPeerLink(a, b, p.ObservedAt, q.ObservedAt)
	if !shared.IsValid() && !peer {
		return nil
	}
	return &VPCCandidate{
		Domain: a.Config.VPCDomain, ID: id, SharedLoopback: shared, PeerLink: peer,
		Members: []VPCMember{
			{Device: p.Device, Mgmt: p.Mgmt, Interface: p.Interface, ConfiguredAt: a.Config.At},
			{Device: q.Device, Mgmt: q.Mgmt, Interface: q.Interface, ConfiguredAt: b.Config.At},
		},
	}
}

func configuredVPC(d *swtele.Device, p Port) string {
	if d == nil || d.Config == nil || d.Config.At.IsZero() || d.Config.At.After(p.ObservedAt) {
		return ""
	}
	domain, err := strconv.Atoi(d.Config.VPCDomain)
	if err != nil || domain <= 0 {
		return ""
	}
	c := d.Config.Port(p.Interface)
	if c == nil {
		return ""
	}
	id, err := strconv.Atoi(c.VPC)
	if err != nil || id <= 0 { // "vpc peer-link" describes a different interface.
		return ""
	}
	return c.VPC
}

type loopbackAddress struct {
	vrf string
	ip  netip.Addr
}

func loopbacks(c *swtele.DeviceConfig) map[loopbackAddress]bool {
	addrs := map[loopbackAddress]bool{}
	for name, p := range c.Ports {
		if p == nil || !strings.HasPrefix(swtele.InterfaceKey(name), "loopback") {
			continue
		}
		for _, prefix := range p.Addresses {
			ip := prefix.Addr()
			if prefix.IsSingleIP() && ip.IsGlobalUnicast() {
				addrs[loopbackAddress{p.VRF, ip}] = true
			}
		}
	}
	return addrs
}

func sharedLoopback(a, b *swtele.DeviceConfig) netip.Addr {
	var lowest netip.Addr
	right := loopbacks(b)
	for addr := range loopbacks(a) {
		if right[addr] && (!lowest.IsValid() || addr.ip.Less(lowest)) {
			lowest = addr.ip
		}
	}
	return lowest
}

func (x *Locator) reciprocalPeerLink(a, b *swtele.Device, first, second time.Time) bool {
	if skew := x.options.MaxSkew; skew > 0 {
		var w observationWindow
		for _, at := range []time.Time{first, second, a.CollectedAt(swtele.DimNeighbors), b.CollectedAt(swtele.DimNeighbors)} {
			var ok bool
			if w, ok = w.add(at, skew); !ok {
				return false
			}
		}
	}
	for _, l := range x.g.LinksOf(a) {
		if l.B.Device == b && l.State == topology.Confirmed && peerLinkPort(a.Config, l.A.Port) && peerLinkPort(b.Config, l.B.Port) {
			return true
		}
	}
	return false
}

func peerLinkPort(c *swtele.DeviceConfig, port string) bool {
	p := c.Port(port)
	if p != nil && p.Aggregate != "" {
		p = c.Port(p.Aggregate)
	}
	return p != nil && p.VPC == "peer-link"
}
