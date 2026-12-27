package swtele

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
)

// Routing is the layer-3 state of a device.
type Routing struct {
	Prefixes   []PrefixObservation `json:"prefixes,omitempty"`
	VRFs       []VRF               `json:"vrfs,omitempty"`
	Summaries  []RouteSummary      `json:"summaries,omitempty"`
	ARP        []ARPEntry          `json:"arp,omitempty"`
	PeerTables []PeerTable         `json:"peer_tables,omitempty"`
	Peers      []Peer              `json:"peers,omitempty"`
	Routes     []Route             `json:"routes,omitempty"`
	Forwarding []ForwardingTable   `json:"forwarding,omitempty"`
	Lookups    []RouteObservation  `json:"lookups,omitempty"`
}

// PrefixObservation records the response to a request for one exact prefix.
// A missing entry is meaningful only when the device explicitly reported no match.
type PrefixObservation struct {
	Prefix     netip.Prefix      `json:"prefix"`
	VRF        string            `json:"vrf,omitempty"`
	Entries    []ForwardingEntry `json:"entries,omitempty"`
	ObservedAt time.Time         `json:"observed_at"`
	Coverage   evidence.Status   `json:"coverage"`
}

// VRF is a routing instance explicitly listed by the device.
type VRF struct {
	Distinguisher string   `json:"distinguisher,omitempty"`
	Families      []string `json:"families,omitempty"`
	Name          string   `json:"name"`
	ID            Opt[int] `json:"id,omitzero"`
	State         string   `json:"state,omitempty"`
}

// RouteSummary holds reported counts scoped to one instance and address family.
// It cannot establish forwarding or next-hop coverage.
type RouteSummary struct {
	Protocols      map[string]RouteProtocolCounts `json:"protocols,omitempty"`
	Configured     Opt[bool]                      `json:"configured,omitzero"`
	Prefixes       Opt[uint64]                    `json:"prefixes,omitzero"`
	ActivePrefixes Opt[uint64]                    `json:"active_prefixes,omitzero"`
	Networks       Opt[uint64]                    `json:"networks,omitzero"`
	Subnets        Opt[uint64]                    `json:"subnets,omitzero"`
	MulticastPaths Opt[uint64]                    `json:"multicast_paths,omitzero"`
	VRF            string                         `json:"vrf,omitempty"`
	Family         string                         `json:"family"`
	Routes         Opt[uint64]                    `json:"routes,omitzero"`
	Paths          Opt[uint64]                    `json:"paths,omitzero"`
	Active         Opt[uint64]                    `json:"active,omitzero"`
}

// RouteProtocolCounts preserves the columns reported for one protocol or instance.
type RouteProtocolCounts struct {
	Routes      Opt[uint64] `json:"routes,omitzero"`
	Active      Opt[uint64] `json:"active,omitzero"`
	Networks    Opt[uint64] `json:"networks,omitzero"`
	Subnets     Opt[uint64] `json:"subnets,omitzero"`
	BestPaths   Opt[uint64] `json:"best_paths,omitzero"`
	BackupPaths Opt[uint64] `json:"backup_paths,omitzero"`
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

// PeerTable is the scope explicitly reported by a routing neighbor command.
// It preserves an observed VRF when its table contains zero peers.
type PeerTable struct {
	Proto   Protocol `json:"protocol"`
	VRF     string   `json:"vrf,omitempty"`
	Process string   `json:"process,omitempty"`
	Family  string   `json:"family,omitempty"`
}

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

// Table returns the protocol, routing instance, process and address family
// that scope this neighbor, normalizing the implicit OSPFv2 family.
func (p Peer) Table() PeerTable {
	family := p.Family
	if p.Proto == ProtoOSPF {
		family = cmp.Or(family, "ipv4")
	}
	return PeerTable{Proto: p.Proto, VRF: cmp.Or(p.VRF, "default"), Family: family, Process: p.Process}
}

// ObservedPeerTable reports whether an observation covers the protocol scope of p.
// A complete IPv4 BGP summary alone says nothing about missing IPv6 sessions.
// Older captures without table headers can identify a scope through a peer row;
// a legacy unscoped IPv4 summary retains its original meaning.
func (r *Routing) ObservedPeerTable(p Peer) bool {
	table := p.Table()
	var scoped bool
	for _, t := range r.PeerTables {
		if t.Proto != p.Proto {
			continue
		}
		scoped = true
		if cmp.Or(t.VRF, "default") == table.VRF && t.Family == table.Family &&
			(p.Process == "" || t.Process == "" || p.Process == t.Process) {
			return true
		}
	}
	if scoped {
		return false
	}
	for _, other := range r.Peers {
		if other.Proto == p.Proto && other.Table().VRF == table.VRF &&
			other.Table().Family == table.Family && (p.Process == "" || other.Process == p.Process) {
			return true
		}
	}
	return table.VRF == "default" && (table.Family == "" || table.Family == "ipv4") && p.Process == ""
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
	// ObservedSource preserves an explicit "fib" or "rib" even for empty tables.
	// Older records infer the source from their installation evidence.
	ObservedSource string `json:"source,omitempty"`
	// IndexedSource retains table-wide FIB/RIB provenance when a read-only
	// historical view materializes just the entries required by one query.
	IndexedSource string            `json:"-"`
	VRF           string            `json:"vrf"`
	Family        string            `json:"family"`
	ObservedAt    time.Time         `json:"observed_at"`
	Coverage      evidence.Status   `json:"coverage"`
	Entries       []ForwardingEntry `json:"entries"`
}

// ForwardingEntry describes an observed prefix and all reported forwarding choices.
type ForwardingEntry struct {
	Prefix    netip.Prefix `json:"prefix"`
	Protocol  Protocol     `json:"protocol"`
	Selected  Opt[bool]    `json:"selected,omitzero"`
	Installed Opt[bool]    `json:"installed,omitzero"`
	// Candidate explicitly identifies a RIB alternative for which the device
	// supplied neither an installation verdict nor a selection verdict.
	Candidate bool      `json:"candidate,omitempty"`
	NextHops  []NextHop `json:"next_hops,omitempty"`
}

// ReportedRouteFields preserves the vendor's printed path columns for display.
// The reported next hop on a direct route can be the device's own address.
type ReportedRouteFields struct {
	Protocol  string `json:"protocol,omitempty"`
	NextHop   string `json:"next_hop,omitempty"`
	Interface string `json:"interface,omitempty"`
}

// NextHop describes a local, connected, discard or recursive forwarding choice.
type NextHop struct {
	Reported ReportedRouteFields `json:"reported,omitzero"`
	// Preference is the reported administrative distance or route preference,
	// and Metric is the device's protocol metric for this particular path.
	Preference Opt[uint64] `json:"preference,omitzero"`
	Metric     Opt[uint64] `json:"metric,omitzero"`
	// CostTuple preserves unlabeled numeric route attributes in device order.
	CostTuple         string     `json:"cost_tuple,omitempty"`
	ReportedFrom      netip.Addr `json:"reported_from,omitzero"`
	AdvertisingRouter netip.Addr `json:"advertising_router,omitzero"`
	Action            string     `json:"action"`
	Address           netip.Addr `json:"address,omitzero"`
	Interface         string     `json:"interface,omitempty"`
	VRF               string     `json:"vrf,omitempty"`
}

// RouteObservation is one device lookup for a specific address. Its coverage
// applies only to Destination. A complete empty entry is an explicit miss.
type RouteObservation struct {
	Destination netip.Addr      `json:"destination"`
	VRF         string          `json:"vrf,omitempty"`
	Source      string          `json:"source"`
	ObservedAt  time.Time       `json:"observed_at"`
	Coverage    evidence.Status `json:"coverage"`
	Entry       ForwardingEntry `json:"entry"`
}

// RecordLookup keeps the most recent answer to one address, source and VRF.
// A later refusal supersedes an earlier positive answer. An untimed failure
// in the current input also suppresses an older answer of uncertain currency.
func (r *Routing) RecordLookup(obs RouteObservation) {
	if obs.VRF == "default" {
		obs.VRF = ""
	}
	i := slices.IndexFunc(r.Lookups, func(old RouteObservation) bool {
		return old.Destination == obs.Destination && old.Source == obs.Source && cmp.Or(old.VRF, "default") == cmp.Or(obs.VRF, "default")
	})
	if i < 0 {
		r.Lookups = append(r.Lookups, obs)
		return
	}
	old := r.Lookups[i]
	if obs.ObservedAt.IsZero() && !obs.Coverage.Complete() || !obs.ObservedAt.Before(old.ObservedAt) {
		r.Lookups[i] = obs
	}
}

// LookupObservations returns the latest RIB and CEF answers for this address.
// An empty VRF includes every observed VRF. "default" selects the default table.
func (r *Routing) LookupObservations(ip netip.Addr, vrf string) []RouteObservation {
	ip = ip.Unmap()
	var matching Routing
	for _, obs := range r.Lookups {
		if obs.Destination == ip && (vrf == "" || cmp.Or(obs.VRF, "default") == vrf) {
			matching.RecordLookup(obs)
		}
	}
	return matching.Lookups
}
