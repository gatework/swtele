package swtele

import (
	"net/netip"
	"time"

	"github.com/gatework/netops/evidence"
)

// Routing is the layer-3 state of a device.
type Routing struct {
	ARP        []ARPEntry        `json:"arp,omitempty"`
	Peers      []Peer            `json:"peers,omitempty"`
	Routes     []Route           `json:"routes,omitempty"`
	Forwarding []ForwardingTable `json:"forwarding,omitempty"`
}

// ARPEntry binds an IPv4 address to a MAC on an interface.
type ARPEntry struct {
	IP        netip.Addr         `json:"ip"`
	MAC       MAC                `json:"mac,omitzero"`
	VLAN      int                `json:"vlan,omitempty"`
	Interface string             `json:"interface,omitempty"`
	VRF       string             `json:"vrf,omitempty"`
	Age       Opt[time.Duration] `json:"age,omitzero"`
	Kind      string             `json:"kind,omitempty"`
	// Incomplete is an unresolved entry.
	Incomplete bool `json:"incomplete,omitempty"`
}

// Protocol is a routing protocol.
type Protocol string

// Routing protocols.
const (
	ProtoOSPF   Protocol = "ospf"
	ProtoBGP    Protocol = "bgp"
	ProtoStatic Protocol = "static"
)

// Peer is a routing adjacency or session.
type Peer struct {
	Proto     Protocol           `json:"protocol"`
	VRF       string             `json:"vrf,omitempty"`
	Family    string             `json:"family,omitempty"`
	Process   string             `json:"process,omitempty"`
	Area      string             `json:"area,omitempty"`
	RouterID  string             `json:"router_id,omitempty"`
	Address   netip.Addr         `json:"address,omitzero"`
	AS        string             `json:"as,omitempty"`
	State     string             `json:"state"`
	Up        Opt[time.Duration] `json:"up,omitzero"`
	Interface string             `json:"interface,omitempty"`
	Prefixes  Opt[int]           `json:"prefixes,omitzero"`
	// Established is the vendor-independent verdict: OSPF Full (or 2-Way
	// with a DROther), BGP Established.
	Established bool `json:"established"`
}

// Dimension identifies the runtime evidence for this peer's protocol.
func (p Peer) Dimension() evidence.Dimension {
	switch p.Proto {
	case ProtoOSPF:
		return DimOSPF
	case ProtoBGP:
		return DimBGP
	case ProtoStatic:
	}
	return ""
}

// Route is one route; the first phase reads static routes from
// configuration only.
type Route struct {
	VRF      string       `json:"vrf,omitempty"`
	Prefix   netip.Prefix `json:"prefix"`
	Proto    Protocol     `json:"protocol"`
	NextHops []string     `json:"next_hops,omitempty"`
}

// ForwardingTable is a runtime table observed for one VRF and address family.
// An empty complete table is meaningful. Configured static routes live in Config.
type ForwardingTable struct {
	VRF        string            `json:"vrf"`
	Family     string            `json:"family"`
	ObservedAt time.Time         `json:"observed_at"`
	Coverage   evidence.Status   `json:"coverage"`
	Entries    []ForwardingEntry `json:"entries"`
}

// ForwardingEntry describes an observed prefix and all reported forwarding choices.
type ForwardingEntry struct {
	Prefix    netip.Prefix `json:"prefix"`
	Protocol  Protocol     `json:"protocol"`
	Selected  Opt[bool]    `json:"selected,omitzero"`
	Installed Opt[bool]    `json:"installed,omitzero"`
	NextHops  []NextHop    `json:"next_hops,omitempty"`
}

// NextHop describes a local, connected, discard or recursive forwarding choice.
type NextHop struct {
	Action    string     `json:"action"`
	Address   netip.Addr `json:"address,omitzero"`
	Interface string     `json:"interface,omitempty"`
	VRF       string     `json:"vrf,omitempty"`
}
