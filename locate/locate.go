// Package locate finds where an endpoint attaches to the network: from an
// IP to its MAC through the fleet's ARP tables, then from the MAC to the
// one edge port that learned it, discarding the infrastructure ports
// (uplinks, stack links, aggregates toward switches) that also learned it
// on the way.
package locate

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// Confidence grades a location.
type Confidence string

// Confidences, from best to worst.
const (
	// Exact: one edge port learned the endpoint alone.
	Exact Confidence = "exact"
	// Shared: one edge port learned it with other endpoints, so an
	// unmanaged switch, AP or hypervisor sits behind the port.
	Shared Confidence = "behind_unmanaged"
	// Candidate: the MAC was learned but attachment is unproven.
	Candidate Confidence = "candidate"
	// Ambiguous: competing bindings, owners or terminal ports remain.
	Ambiguous Confidence = "ambiguous"
	// GatewayOnly: the IP resolves to a MAC but no switch forwards it.
	GatewayOnly Confidence = "gateway_only"
	// Unknown: neither ARP nor any forwarding table knows the endpoint.
	Unknown Confidence = "unknown"
	// Device: the address belongs to a network device of the ledger.
	Device Confidence = "network_device"
)

// Options tune location.
type Options struct {
	// TrunkLimit is how many MACs a trunk port may learn before it counts
	// as infrastructure although no neighbor is advertised. 0 means 32.
	TrunkLimit int
	// MaxSkew bounds the span of observations used to establish one attachment. Zero disables the time check.
	MaxSkew   time.Duration
	Site, VRF string
	VLAN      int
}

// Gateway is a layer-3 interface resolving the endpoint.
type Gateway struct {
	Device    string `json:"device"`
	Mgmt      string `json:"mgmt"`
	Interface string `json:"interface"`
	VRF       string `json:"vrf,omitempty"`
	VLAN      int    `json:"vlan,omitempty"`
}

// Port is a switch port that learned the endpoint.
type Port struct {
	ObservedAt     time.Time `json:"observed_at,omitzero"`      // MAC table observation.
	RoleObservedAt time.Time `json:"role_observed_at,omitzero"` // Evidence for the port role.
	Device         string    `json:"device"`
	Mgmt           string    `json:"mgmt"`
	Interface      string    `json:"interface"`
	Desc           string    `json:"description,omitempty"`
	VLAN           int       `json:"vlan,omitempty"`
	Role           string    `json:"role"`
	Speed          uint64    `json:"speed_bps,omitempty"`
	Up             bool      `json:"up"`
	// MACs is how many endpoints the port learned.
	MACs int `json:"macs"`
	// Neighbor is what LLDP/CDP sees behind the port.
	Neighbor string `json:"neighbor,omitempty"`
	// Peers preserves the advertisements on an access port facing unmanaged equipment.
	Peers []Peer `json:"peers,omitempty"`
	// Reason explains the evidence missing from a candidate.
	Reason string `json:"reason,omitempty"`
}

// Location is the answer for one endpoint.
type Location struct {
	// NetworkScope identifies a catalog routing scope used to resolve this endpoint.
	RoutingVRF   string         `json:"routing_vrf,omitempty"`
	NetworkScope string         `json:"network_scope,omitempty"`
	Bindings     []Binding      `json:"bindings,omitempty"`
	Owners       []AddressOwner `json:"owners,omitempty"`
	Query        string         `json:"query"`
	IP           netip.Addr     `json:"ip,omitzero"`
	MAC          swtele.MAC     `json:"mac,omitzero"`
	OUI          string         `json:"oui,omitempty"`
	Confidence   Confidence     `json:"confidence"`
	Gateways     []Gateway      `json:"gateways,omitempty"`
	// Seen are the other devices holding an ARP entry for the IP, such as
	// switches whose management SVI shares the subnet.
	Seen []Gateway `json:"seen,omitempty"`
	// Access is the edge port the endpoint attaches to.
	Access []Port `json:"access,omitempty"`
	// VPC explains two terminal observations consistent with a configured vPC.
	VPC *VPCCandidate `json:"vpc_candidate,omitempty"`
	// Candidates learned the MAC without sufficient evidence of attachment.
	Candidates []Port `json:"candidates,omitempty"`
	// Path is every transit port that learned it, upstream first.
	Path []Port `json:"path,omitempty"`
	// Device and Interface name the network device owning the address,
	// when Confidence is Device.
	Device    string `json:"device,omitempty"`
	Interface string `json:"interface,omitempty"`
	// Notes explain anomalies: IP conflicts, MAC on several edges.
	Notes []string `json:"notes,omitempty"`
}

// Attachment returns a single established access port or device uplink.
func (l Location) Attachment() (Port, bool) {
	if len(l.Access) == 1 && (l.Confidence == Exact || l.Confidence == Shared || l.Confidence == Device) {
		return l.Access[0], true
	}
	return Port{}, false
}

// Locator answers location queries against one ledger.
type Locator struct {
	l       *ledger.Ledger
	g       *topology.Graph
	limit   int
	options Options
	paths   map[pathWindow]bool // private to one fleet-wide Sightings query
}

// New returns a locator for l and its topology.
func New(l *ledger.Ledger, g *topology.Graph, o Options) *Locator {
	if o.TrunkLimit <= 0 {
		o.TrunkLimit = 32
	}
	return &Locator{l: l, g: g, limit: o.TrunkLimit, options: o}
}

// Locate resolves an IP address or a MAC address.
func (x *Locator) Locate(query string) Location {
	loc := Location{Query: query, Confidence: Unknown}
	ip, err := netip.ParseAddr(strings.TrimSpace(query))
	if err == nil {
		loc.IP = ip.Unmap()
		if x.ownedAddress(&loc) {
			x.checkOwnedIP(&loc)
			return loc
		}
		x.resolveIP(&loc, true)
	} else if mac, err := swtele.ParseMAC(query); err == nil {
		loc.MAC = mac
		x.resolveMAC(&loc)
		if loc.Confidence == Ambiguous {
			return loc
		}
	} else {
		loc.Notes = append(loc.Notes, "无法识别的 IP 或 MAC 地址")
		return loc
	}
	x.pickGateways(&loc)
	if loc.MAC.IsZero() {
		return loc
	}
	loc.OUI = loc.MAC.OUI()
	if ip.IsValid() {
		if x.managedRespondent(loc.MAC, loc.Bindings[0].Site) {
			loc.Confidence = GatewayOnly
			loc.Notes = append(loc.Notes, "ARP 绑定指向受管设备的 MAC，台账中没有该 IP 的接口归属记录")
			return loc
		}
	} else if x.ownedMAC(&loc) {
		return loc
	}
	x.place(&loc, ip.IsValid())
	if len(loc.Access) > 1 {
		loc.VPC = x.vpcCandidate(&loc)
		if loc.VPC == nil {
			loc.Notes = append(loc.Notes, fmt.Sprintf("同一 MAC 出现在 %d 个末端口，缺少确认唯一接入位置的证据", len(loc.Access)))
		}
	}
	return loc
}

func hasAddr(i *swtele.Interface, ip netip.Addr) bool {
	for _, a := range i.Addresses {
		if a.Prefix.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

func gatewayOf(r ledger.ARPRef) Gateway {
	g := Gateway{Device: r.Device.Name(), Mgmt: r.Device.Identity.Mgmt.String(), Interface: r.Entry.Interface, VLAN: r.Entry.VLAN, VRF: r.Entry.VRF}
	reported := r.Device.Interfaces.Get(r.Entry.Interface)
	if reported != nil && g.VRF == "" {
		g.VRF = reported.VRF
	}
	// Comware may report an L2 learning port. Keep an explicitly identified
	// L3 interface, otherwise infer only a unique best subnet in this VRF.
	key := swtele.InterfaceKey(r.Entry.Interface)
	reportedL3 := strings.HasPrefix(key, "vlan") || strings.HasPrefix(key, "loopback") ||
		reported != nil && (reported.Kind == swtele.KindSVI || len(reported.Addresses) > 0 ||
			reported.Switching != nil && reported.Switching.Mode == swtele.ModeRouted)
	if !reportedL3 {
		if i := gatewaySubnet(r.Device, r.Entry.IP, g.VRF); i != nil {
			g.Interface = i.Name
		}
	}
	return g
}

func appendGateway(gs []Gateway, r ledger.ARPRef) []Gateway {
	g := gatewayOf(r)
	if slices.Contains(gs, g) {
		return gs
	}
	return append(gs, g)
}

// gatewaySubnet returns nil when equal-length prefixes belong to different interfaces.
func gatewaySubnet(d *swtele.Device, ip netip.Addr, vrf string) *swtele.Interface {
	var best *swtele.Interface
	longest := -1
	for _, i := range d.Interfaces.All() {
		if vrfKey(i.VRF) != vrfKey(vrf) {
			continue
		}
		for _, a := range i.Addresses {
			p := a.Prefix
			bits := p.Bits()
			if bits < longest || bits == p.Addr().BitLen() || !p.Contains(ip) {
				continue
			}
			if bits > longest {
				best, longest = i, bits
			} else if best != i {
				best = nil
			}
		}
	}
	return best
}

// virtualMAC matches first-hop redundancy MACs (VRRP, HSRP v1/v2), which
// every switch on the segment learns toward the active gateway.
func virtualMAC(m swtele.MAC) bool { return virtualProtocol(m) != "" }

func virtualProtocol(m swtele.MAC) string {
	switch {
	case m[0] == 0 && m[1] == 0 && m[2] == 0x5e && m[3] == 0 && (m[4] == 1 || m[4] == 2):
		return "vrrp"
	case m[0] == 0 && m[1] == 0 && m[2] == 0x0c && (m[3] == 0x07 && m[4] == 0xac || m[3] == 0x9f && m[4]&0xf0 == 0xf0):
		return "hsrp"
	}
	return ""
}

// Association identifies the source and sample of an external address binding.
type Association struct {
	Source string     `json:"source"`
	Device netip.Addr `json:"device"`
	At     time.Time  `json:"at,omitzero"`
	AP     string     `json:"ap,omitempty"`
	SSID   string     `json:"ssid,omitempty"`
	VRF    string     `json:"vrf,omitempty"`
	VNI    int        `json:"vni,omitempty"`
	Remote netip.Addr `json:"remote_vtep,omitzero"`
	Port   string     `json:"port,omitempty"`
}

// Sighting is where one endpoint was attached in one batch.
type Sighting struct {
	ForwardingAt time.Time     `json:"forwarding_at,omitzero"`
	Associations []Association `json:"associations,omitempty"`
	// Ports retains every alternative together in one observation.
	Ports          []Port        `json:"ports,omitempty"`
	Peers          []Peer        `json:"peers,omitempty"`
	VPC            *VPCCandidate `json:"vpc_candidate,omitempty"`
	Level          string        `json:"level,omitempty"`
	Bindings       []Binding     `json:"bindings,omitempty"` // Original ARP observations supporting this sighting.
	RoleObservedAt time.Time     `json:"role_observed_at,omitzero"`
	Site           string        `json:"site,omitempty"`
	VRF            string        `json:"vrf,omitempty"`
	DeviceID       string        `json:"device_id,omitempty"`
	// ObservedAt is the most recent sample supporting this attachment.
	ObservedAt time.Time  `json:"observed_at,omitzero"`
	IP         netip.Addr `json:"ip"`
	MAC        swtele.MAC `json:"mac"`
	VLAN       int        `json:"vlan,omitempty"`
	Device     string     `json:"device"`
	Mgmt       string     `json:"mgmt"`
	Port       string     `json:"port"`
	Confidence Confidence `json:"confidence"`
}

// Location reconstructs the wired evidence used when correlating an external source.
func (s Sighting) Location() Location {
	l := Location{IP: s.IP, MAC: s.MAC, Confidence: s.Confidence, Bindings: s.Bindings, VPC: s.VPC}
	if s.Mgmt != "" {
		l.Access = []Port{{Device: s.Device, Mgmt: s.Mgmt, Interface: s.Port, VLAN: s.VLAN, Peers: s.Peers, ObservedAt: cmp.Or(s.ForwardingAt, s.ObservedAt), RoleObservedAt: s.RoleObservedAt}}
	}
	for _, p := range s.Ports {
		if p.Reason != "" {
			l.Candidates = append(l.Candidates, p)
		} else {
			l.Access = append(l.Access, p)
		}
	}
	return l
}

// Sightings locates every resolved ARP entry of the ledger, one per IP
// and MAC pair, keeping those placed on an access port.
func (x *Locator) Sightings() []Sighting { return x.sightings(false, netip.Addr{}, swtele.MAC{}) }

// Observations includes competing or unverified learning ports. They describe a
// single scoped observation and never identify independent terminal moves.
func (x *Locator) Observations() []Sighting { return x.sightings(true, netip.Addr{}, swtele.MAC{}) }

func (x *Locator) sightings(includeCandidates bool, ip netip.Addr, mac swtele.MAC) []Sighting {
	type observedNetwork struct {
		ip        netip.Addr
		site, vrf string
		vlan      int
	}
	paths := map[pathWindow]bool{}
	seen := map[observedNetwork]bool{}
	var out []Sighting
	for _, d := range x.l.Devices() {
		for _, e := range d.L3.ARP {
			e.IP = e.IP.Unmap()
			if ip.IsValid() && e.IP != ip.Unmap() || !mac.IsZero() && e.MAC != mac {
				continue
			}
			ref := ledger.ARPRef{Device: d, Entry: e}
			if !x.matches(ref) || e.Incomplete || e.MAC.IsZero() || x.managedRespondent(e.MAC, d.Identity.Site) {
				continue
			}
			n := observedNetwork{e.IP, d.Identity.Site, vrfKey(arpVRF(ref)), e.VLAN}
			if seen[n] {
				continue
			}
			seen[n] = true
			scoped := *x
			scoped.paths = paths
			scoped.options.Site, scoped.options.VLAN = n.site, n.vlan
			// FDB facts identify a broadcast domain through site and VLAN. If ARP
			// shows different VRFs there, the port alone cannot distinguish them.
			scoped.options.VRF = ""
			loc := Location{IP: e.IP, Confidence: Unknown}
			scoped.resolveIP(&loc, false)
			if loc.MAC.IsZero() {
				if includeCandidates {
					out = append(out, scoped.conflictSightings(loc, n.site, n.vrf, n.vlan)...)
				}
				continue
			}
			scoped.options.VRF = cmp.Or(n.vrf, "default")
			if scoped.ownedAddress(&loc) {
				continue
			}
			scoped.place(&loc, true)
			if s, ok := scoped.sighting(&loc, n.site, n.vrf, n.vlan, includeCandidates); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// A conflicting address has no unique MAC. Keep each scoped ARP binding and
// its learning ports available to the conflict inventory without claiming a move.
func (x *Locator) conflictSightings(loc Location, site, vrf string, vlan int) []Sighting {
	if loc.Confidence != Ambiguous {
		return nil
	}
	byMAC := map[swtele.MAC]*Sighting{}
	var order []swtele.MAC
	for _, b := range loc.Bindings {
		if site != b.Site || vrf != vrfKey(b.VRF) || vlan != b.VLAN {
			continue
		}
		s := byMAC[b.MAC]
		if s == nil {
			s = &Sighting{IP: loc.IP, MAC: b.MAC, Site: site, VRF: vrf, VLAN: vlan, Confidence: Ambiguous, Level: string(Ambiguous)}
			byMAC[b.MAC] = s
			order = append(order, b.MAC)
		}
		s.Bindings = append(s.Bindings, b)
		if b.ObservedAt.After(s.ObservedAt) {
			s.ObservedAt = b.ObservedAt
		}
	}
	var rows []Sighting
	for _, mac := range order {
		s := byMAC[mac]
		l := s.Location()
		x.place(&l, true)
		s.Ports = slices.Concat(l.Access, l.Candidates)
		rows = append(rows, *s)
	}
	return rows
}

func (x *Locator) sighting(loc *Location, site, vrf string, vlan int, includeCandidates bool) (Sighting, bool) {
	s := Sighting{IP: loc.IP, MAC: loc.MAC, Site: site, VRF: vrf, VLAN: vlan, Bindings: loc.Bindings, Confidence: loc.Confidence}
	if a, ok := loc.Attachment(); ok {
		s.ObservedAt, s.ForwardingAt, s.RoleObservedAt = a.ObservedAt, a.ObservedAt, a.RoleObservedAt
		s.DeviceID = x.l.Device(a.Mgmt).Identity.Normalize().ID
		s.Device, s.Mgmt, s.Port, s.VLAN, s.Peers = a.Device, a.Mgmt, a.Interface, a.VLAN, a.Peers
	} else if includeCandidates && (len(loc.Access) > 0 || len(loc.Candidates) > 0) {
		loc.VPC = x.vpcCandidate(loc)
		s.VPC = loc.VPC
		s.Ports = slices.Concat(loc.Access, loc.Candidates)
		for _, p := range s.Ports {
			if p.ObservedAt.After(s.ObservedAt) {
				s.ObservedAt = p.ObservedAt
			}
		}
	} else {
		return s, false
	}
	s.Level = loc.WiredLevel()
	return s, true
}

// WiredLevel identifies the most specific attachment supported by the switch ledger.
func (l Location) WiredLevel() string {
	if l.VPC != nil {
		return "vpc_candidate"
	}
	if peer, ok := l.AccessPeer(); ok && peer.Kind == PeerAP {
		if peer.Owns(l.IP, l.MAC) {
			return "ap_device"
		}
		return "ap_uplink"
	}
	return string(l.Confidence)
}

func (x *Locator) resolveIP(loc *Location, includeGateways bool) {
	type key struct {
		mac       swtele.MAC
		vrf, site string
		vlan      int
	}
	networks := map[key]bool{}
	for _, r := range x.l.ARP(loc.IP) {
		if !x.matches(r) || r.Entry.Incomplete || r.Entry.MAC.IsZero() {
			continue
		}
		b := bindingOf(r)
		loc.Bindings = append(loc.Bindings, b)
		networks[key{b.MAC, vrfKey(b.VRF), b.Site, b.VLAN}] = true
		if includeGateways {
			x.addGateway(loc, r)
		}
	}
	switch len(networks) {
	case 0:
	case 1:
		loc.MAC = loc.Bindings[0].MAC
	default:
		loc.Confidence = Ambiguous
		if len(loc.ConflictingMACs()) > 0 {
			loc.Notes = append(loc.Notes, "同一范围存在多个 MAC，需核对各自的学习位置和 IP 归属")
			return
		}
		loc.Notes = append(loc.Notes, "发现多个 MAC 或网络范围，请按站点、VRF、VLAN 核对地址绑定")
	}
}

// place sorts every port that learned the MAC into transit and terminal
// ports. A port facing a managed device is transit even when that device
// has aged the entry out: the endpoint sits further along. Edge ports, and
// ports facing an unmanaged neighbor (an AP, a desk switch), are terminal.
func (x *Locator) place(loc *Location, byIP bool) {
	bindings, missingARP := x.supportingBindings(loc, byIP)
	if virtualMAC(loc.MAC) {
		loc.Notes = append(loc.Notes, "该 MAC 为 VRRP/HSRP 虚拟网关地址")
	}
	type learnedPort struct {
		vlan int
		dev  *swtele.Device
		key  string
	}
	seen := map[learnedPort]bool{}
	for _, r := range x.l.MACs(loc.MAC) {
		if !r.Entry.OnPort() || !x.portInScope(r, loc) {
			continue
		}
		key := learnedPort{r.Entry.VLAN, r.Device, swtele.InterfaceKey(r.Entry.Port)}
		if seen[key] {
			continue // repeated evidence for the same VLAN and port
		}
		seen[key] = true
		p, peer, hasPeer := x.port(r)
		switch {
		case x.options.MaxSkew > 0 && (peer.Device != nil || peer.Unobserved) && !sameWindow(p.ObservedAt, r.Device.CollectedAt(swtele.DimNeighbors), x.options.MaxSkew):
			p.RoleObservedAt = r.Device.CollectedAt(swtele.DimNeighbors)
			p.Reason = "经过口的邻接与 MAC 表采样时间未知或超出关联窗口"
			loc.Candidates = append(loc.Candidates, p)
		case peer.Unobserved || peer.Ambiguous:
			p.Reason = "受管对端缺少可唯一对应的观测，接入位置待核实"
			loc.Candidates = append(loc.Candidates, p)
		case peer.Device != nil, p.Role == string(topology.RoleStack), p.Role == string(topology.RoleUnused):
			loc.Path = append(loc.Path, p)
		case p.Role == string(topology.RoleEdge), p.Role == string(topology.RoleInfra) && hasPeer:
			if missingARP {
				p.Reason = "ARP 表不完整，地址绑定待核实"
			} else {
				p.Reason = x.attachmentEvidence(bindings, r.Device, &p, hasPeer)
			}
			if p.Reason != "" {
				loc.Candidates = append(loc.Candidates, p)
			} else {
				loc.Access = append(loc.Access, p)
			}
		case p.Role == string(topology.RoleInfra):
			loc.Path = append(loc.Path, p)
		default:
			p.Reason = "已学到该 MAC，缺少可确认接入口的邻居记录或端口配置"
			loc.Candidates = append(loc.Candidates, p)
		}
	}
	classify(loc)
}

// classify resolves the observations into an endpoint location.
func classify(loc *Location) {
	slices.SortStableFunc(loc.Path, func(a, b Port) int { return cmp.Compare(b.MACs, a.MACs) })
	switch {
	case len(loc.Access) > 1:
		loc.Confidence = Ambiguous
	case len(loc.Candidates) > 0:
		if len(loc.Access) == 1 {
			p := loc.Access[0]
			p.Reason = "该口有接入证据，仍有其他学习端口待核实"
			loc.Candidates = append(loc.Candidates, p)
			loc.Access = nil
		}
		loc.Confidence = Candidate
		loc.Notes = append(loc.Notes, "转发表中有端口缺少邻居或接入证据，无法确认唯一接入位置")
	case len(loc.Access) == 1:
		a := loc.Access[0]
		switch {
		case len(a.Peers) > 1:
			loc.Confidence = Shared
			loc.Notes = append(loc.Notes, "接入口有多个邻接通告，终端与对端设备的对应关系待核实")
		case a.Role == string(topology.RoleInfra):
			loc.Confidence = Shared
			if len(a.Peers) == 0 || a.Peers[0].Kind != PeerAP && !a.Peers[0].Owns(loc.IP, loc.MAC) {
				loc.Notes = append(loc.Notes, fmt.Sprintf("接入口通告非受管邻居 %s", cmp.Or(a.Neighbor, "（未通告名称）")))
			}
		case a.MACs > 1:
			loc.Confidence = Shared
			loc.Notes = append(loc.Notes, fmt.Sprintf("接入口学到 %d 个 MAC，口下可能有非管交换机、AP 或虚拟化主机", a.MACs))
		default:
			loc.Confidence = Exact
		}
	case len(loc.Gateways) > 0 || len(loc.Seen) > 0 || len(loc.Path) > 0:
		loc.Confidence = GatewayOnly
		if len(loc.Path) > 0 {
			loc.Notes = append(loc.Notes, "仅在设备互联端口上学到：接入层表项可能已老化，或终端位于台账外设备之后")
		}
	}
}

// port describes the forwarding port and its observed peer, if any.
func (x *Locator) port(r ledger.MACRef) (Port, topology.End, bool) {
	d := r.Device
	p := Port{ObservedAt: d.CollectedAt(swtele.DimMAC), Device: d.Name(), Mgmt: d.Identity.Mgmt.String(), Interface: r.Entry.Port, VLAN: r.Entry.VLAN, MACs: x.l.PortMACs(d, r.Entry.Port)}
	role := x.g.Role(d, r.Entry.Port)
	peer, hasPeer := x.g.Peer(d, r.Entry.Port)
	if peer.Ambiguous {
		if remote := x.bundlePeer(d, p); remote != nil {
			peer = topology.End{Device: remote}
		}
	}
	if i := d.Interfaces.Get(r.Entry.Port); i != nil {
		p.Desc, p.Up = i.Desc, i.Up()
		p.Speed = i.Speed.Or(0)
		switch {
		case i.Oper == swtele.StateDown:
			role = topology.RoleUnused
		case !hasPeer && role == topology.RoleEdge && i.Switching != nil && i.Switching.Mode == swtele.ModeTrunk && p.MACs > x.limit:
			role = topology.RoleInfra
		}
	}
	p.Neighbor = peer.Name
	if peer.Device != nil {
		p.Neighbor = peer.Device.Name()
	} else if hasPeer && !peer.Unobserved && !peer.Ambiguous {
		p.Peers = x.portPeers(d, r.Entry.Port)
		switch len(p.Peers) {
		case 1:
			p.Neighbor = p.Peers[0].Name
			if p.Peers[0].Kind == PeerAP && role != topology.RoleUnused && role != topology.RoleStack {
				role = topology.RoleInfra
			}
		default:
			p.Neighbor = ""
		}
	}
	p.Role = string(role)
	return p, peer, hasPeer
}

// device answers for an address of a network device in the ledger.
func (x *Locator) device(loc *Location, owner *swtele.Device, match *swtele.Interface, identityAt time.Time) {
	loc.Confidence, loc.Device = Device, owner.Name()
	if match == nil {
		return
	}
	loc.Interface = match.Name
	if !match.MAC.IsZero() {
		loc.MAC, loc.OUI = match.MAC, match.MAC.OUI()
	}
	if e, ok := x.uplink(owner, match.Name, identityAt); ok {
		loc.Access = []Port{{Device: e.Device.Name(), Mgmt: e.Device.Identity.Mgmt.String(), Interface: e.Port, Role: string(x.g.Role(e.Device, e.Port)), Neighbor: owner.Name()}}
	}
}

// A managed peer is enough to classify a transit port. Naming a device's
// attachment requires a unique reciprocal link at both ends.
func (x *Locator) uplink(owner *swtele.Device, port string, identityAt time.Time) (topology.End, bool) {
	peer := x.solePeer(owner, port)
	if peer.Device == nil || x.solePeer(peer.Device, peer.Port).Device != owner {
		return topology.End{}, false
	}
	if skew := x.options.MaxSkew; skew > 0 {
		var w observationWindow
		for _, at := range []time.Time{identityAt, owner.CollectedAt(swtele.DimNeighbors), peer.Device.CollectedAt(swtele.DimNeighbors)} {
			var ok bool
			if w, ok = w.Add(at, skew); !ok {
				return topology.End{}, false
			}
		}
	}
	return peer, true
}

func (x *Locator) solePeer(d *swtele.Device, port string) topology.End {
	var peer topology.End
	for link := range x.g.LinksOn(d, port) {
		if peer.Device != nil || !link.ConfirmedWith() {
			return topology.End{}
		}
		peer = link.B
	}
	return peer
}

// addGateway files an ARP holder as candidate gateway when it routes, as
// a mere observer otherwise; pickGateways narrows the candidates.
func (x *Locator) addGateway(loc *Location, r ledger.ARPRef) {
	if x.l.Router(r.Device) {
		loc.Gateways = appendGateway(loc.Gateways, r)
	} else {
		loc.Seen = appendGateway(loc.Seen, r)
	}
}

// pickGateways keeps, when some candidates are default gateways of other
// devices, only those: the switches of a management VLAN all route and
// all hold its ARP entries, but only the core is their gateway.
func (x *Locator) pickGateways(loc *Location) {
	var gw, rest []Gateway
	for _, g := range loc.Gateways {
		if d := x.l.Device(g.Mgmt); d != nil && x.l.DefaultGateway(d) {
			gw = append(gw, g)
		} else {
			rest = append(rest, g)
		}
	}
	if len(gw) > 0 {
		loc.Gateways, loc.Seen = gw, append(loc.Seen, rest...)
	}
}

// A partial reporter can contribute a candidate or a conflict, but cannot
// establish a unique address binding. The complete reporter must also pass
// attachmentEvidence's time window and adjacency checks.
func (x *Locator) supportingBindings(loc *Location, byIP bool) ([]Binding, bool) {
	var bindings []Binding
	for _, b := range loc.Bindings {
		if d := x.l.Device(b.Mgmt); d != nil && d.Coverage.Complete(swtele.DimARP) {
			bindings = append(bindings, b)
		}
	}
	needARP := byIP || x.options.VRF != "" && len(loc.Bindings) != 0
	if needARP && len(bindings) == 0 {
		loc.Notes = append(loc.Notes, "ARP 表不完整，地址绑定待核实")
		return nil, true
	}
	return bindings, false
}
