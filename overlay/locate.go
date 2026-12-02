package overlay

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

// WiredPort identifies a wired attachment observation for an access point.
type WiredPort struct {
	Power      swtele.AdvertisedPower `json:"advertised_power,omitzero"`
	Device     netip.Addr             `json:"device"`
	Port       string                 `json:"port"`
	Source     string                 `json:"source"`
	Confidence locate.Confidence      `json:"confidence,omitempty"`
	At         time.Time              `json:"at,omitzero"`
	Status     evidence.Status        `json:"status"`
}

// Match contains one direct IP or MAC observation plus its supporting facts.
type Match struct {
	Binding
	Kind      Kind          `json:"kind"`
	DualHomed bool          `json:"dual_homed,omitempty"`
	VPC       *VPCProof     `json:"vpc_proof,omitempty"`
	Owners    []netip.Addr  `json:"vtep_owners,omitempty"`
	Ports     []Binding     `json:"local_ports,omitempty"`
	APs       []AccessPoint `json:"access_points,omitempty"`
	APPorts   []WiredPort   `json:"ap_ports,omitempty"`
	Gaps      []string      `json:"gaps,omitempty"`
}

// Result preserves competing addresses, attachments and routing scopes.
type Result struct {
	Matches   []Match  `json:"matches"`
	Ambiguous bool     `json:"ambiguous"`
	Gaps      []string `json:"gaps,omitempty"`
}

// Lookup resolves an IP within this snapshot.
func (s *Snapshot) Lookup(ip netip.Addr, scope Scope, maxSkew ...time.Duration) Result {
	return Locate([]Snapshot{*s}, ip, scope, maxSkew...)
}

// Locate returns observations of the queried IP from the supplied historical snapshots.
func Locate(snaps []Snapshot, ip netip.Addr, scope Scope, maxSkew ...time.Duration) Result {
	if !ip.IsValid() {
		return Result{Gaps: []string{"invalid_address"}}
	}
	ip = ip.Unmap()
	return lookup(snaps, scope, limit(maxSkew), func(b Binding) bool { return b.IP.IsValid() && b.IP.Unmap() == ip })
}

// LocateMAC preserves all IP bindings for the queried MAC.
func LocateMAC(snaps []Snapshot, mac swtele.MAC, scope Scope, maxSkew ...time.Duration) Result {
	if mac.IsZero() || mac.Multicast() {
		return Result{Gaps: []string{"invalid_mac"}}
	}
	key := mac.String()
	return lookup(snaps, scope, limit(maxSkew), func(b Binding) bool { return b.MAC == key })
}

func lookup(snaps []Snapshot, scope Scope, skew time.Duration, matches func(Binding) bool) Result {
	r := Result{Matches: []Match{}}
	type endpoint struct {
		origin, vrf, mac, ssid, ap string
		vni, vlan                  int
	}
	identities := map[endpoint]bool{}
	for _, s := range snaps {
		if scope.Origin != "" && scope.Origin != s.Origin {
			continue
		}
		for _, b := range s.Bindings {
			b = atScope(b, skew)
			if !matches(b) || !b.Status.Usable() || (scope.VRF != "" && scope.VRF != b.VRF) || (scope.VLAN != 0 && scope.VLAN != b.VLAN) || (scope.VNI != 0 && scope.VNI != b.VNI) {
				continue
			}
			m := enrichedMatch(&s, b, skew)
			key := endpoint{origin: s.Origin, vrf: b.VRF, mac: b.MAC, vni: b.VNI, ssid: b.SSID, ap: b.AP}
			if b.VNI == 0 {
				key.vlan = b.VLAN
			}
			identities[key] = true
			r.Matches = append(r.Matches, m)
		}
	}
	r.Ambiguous = len(identities) > 1 || contested(r.Matches)
	if len(r.Matches) == 0 {
		r.Gaps = append(r.Gaps, "no_matching_observation")
	}
	return r
}

// A unique MAC does not guarantee a unique attachment. Confirmed member
// ports of the same multi-chassis bundle count as one site.
func contested(matches []Match) bool {
	type port struct {
		host netip.Addr
		port string
	}
	seen := map[port]bool{}
	var pairs [][]port
	for _, m := range matches {
		if len(m.Owners) > 1 && !m.DualHomed {
			return true
		}
		if strings.Contains(m.Flags, "Dup") || strings.Contains(m.Flags, "PF") {
			return true
		}
		var observed []port
		for _, p := range m.Ports {
			k := port{p.Device, swtele.InterfaceKey(p.Port)}
			seen[k] = true
			observed = append(observed, k)
		}
		if m.DualHomed {
			pairs = append(pairs, observed)
		}
	}
	if len(seen) < 2 {
		return false
	}
	for _, pair := range pairs {
		if len(seen) == 2 && len(pair) > 1 && slices.ContainsFunc(pair, func(k port) bool { return k != pair[0] }) {
			return false
		}
	}
	return true
}

// Tenant names and bridge-domain mappings may come from an earlier capture.
func atScope(b Binding, skew time.Duration) Binding {
	if skew == 0 {
		return b
	}
	if b.VNI > 0 && !aligned(b.At, b.VNIAt, skew) {
		b.VNI = 0
	}
	if b.VRF != "" && !aligned(b.At, b.VRFAt, skew) {
		b.VRF = ""
	}
	return b
}

func sameDomain(a, b Binding) bool {
	if a.Origin != b.Origin || (a.VRF != "" && b.VRF != "" && a.VRF != b.VRF) {
		return false
	}
	if a.VNI != 0 && b.VNI != 0 {
		return a.VNI == b.VNI && (a.Device != b.Device || a.VLAN == 0 || b.VLAN == 0 || a.VLAN == b.VLAN)
	}
	return a.Device == b.Device && a.VLAN != 0 && a.VLAN == b.VLAN
}

func enrichFabric(m *Match, s *Snapshot, skew time.Duration) {
	owner := map[netip.Addr]bool{}
	if m.Remote.IsValid() {
		for _, v := range s.VTEPs {
			if v.Status.Complete() && aligned(m.At, v.At, skew) && (v.Address == m.Remote || v.Primary == m.Remote) {
				owner[v.Device] = true
			}
		}
		for host := range owner {
			m.Owners = append(m.Owners, host)
		}
		slices.SortFunc(m.Owners, netip.Addr.Compare)
		if len(owner) == 0 {
			m.Gaps = append(m.Gaps, "unknown_vtep_owner")
		}
		up := slices.ContainsFunc(s.Peers, func(p Peer) bool {
			return p.Device == m.Device && p.Address == m.Remote && p.Status.Complete() && aligned(m.At, p.At, skew) && strings.EqualFold(p.State, "up")
		})
		if !up {
			m.Gaps = append(m.Gaps, "nve_peer_unconfirmed")
		}
	} else if m.Local {
		owner[m.Device] = true
	}
	for _, p := range s.Bindings {
		p = atScope(p, skew)
		if p.Local && p.Port != "" && owner[p.Device] && p.Status.Usable() && aligned(m.At, p.At, skew) && p.MAC == m.MAC && sameDomain(m.Binding, p) && (!p.IP.IsValid() || !m.IP.IsValid() || m.IP == p.IP) {
			m.Ports = append(m.Ports, p)
		}
	}
	if len(owner) > 1 {
		m.VPC = proveVPC(m, s, skew)
		m.DualHomed = m.VPC != nil
		if !m.DualHomed {
			m.Gaps = append(m.Gaps, "dual_homing_unconfirmed")
		}
	}
	if len(m.Ports) == 0 {
		m.Gaps = append(m.Gaps, "local_port_unconfirmed")
	}
}

// AttachAPs resolves AP uplinks using chassis MAC or management IP from LLDP/CDP.
// When neither is reported by neighbors it falls back to the wired MAC location.
// All competing attachments are retained.
func AttachAPs(r *Result, l *ledger.Ledger, g *topology.Graph, maxSkew ...time.Duration) {
	skew := limit(maxSkew)
	if r == nil || l == nil || g == nil {
		return
	}
	for n := range r.Matches {
		m := &r.Matches[n]
		if m.Kind != Wireless || len(m.APs) == 0 {
			continue
		}
		var ports []WiredPort
		for _, ap := range m.APs {
			if !aligned(m.At, ap.At, skew) {
				continue
			}
			for _, p := range apPorts(ap, l, g, skew) {
				if aligned(m.At, p.At, skew) && aligned(ap.At, p.At, skew) {
					ports = append(ports, p)
				}
			}
		}
		slices.SortFunc(ports, func(a, b WiredPort) int {
			return cmp.Or(a.Device.Compare(b.Device), cmp.Compare(swtele.InterfaceKey(a.Port), swtele.InterfaceKey(b.Port)), cmp.Compare(a.Source, b.Source), powerOrder(a.Power)-powerOrder(b.Power))
		})
		m.APPorts = slices.CompactFunc(ports, func(a, b WiredPort) bool {
			return a.Device == b.Device && swtele.InterfaceKey(a.Port) == swtele.InterfaceKey(b.Port)
		})
		if len(m.APPorts) > 1 {
			r.Ambiguous = true
		}
		if len(m.APPorts) != 1 {
			m.Gaps = append(m.Gaps, "ap_wired_port_unconfirmed")
		}
	}
}

func enrichedMatch(s *Snapshot, b Binding, skew time.Duration) Match {
	m := Match{Kind: s.Kind, Binding: b}
	if !b.Status.Complete() {
		m.Gaps = append(m.Gaps, "partial_dimension")
	}
	if strings.Contains(b.Flags, "Dup") || strings.Contains(b.Flags, "PF") {
		m.Gaps = append(m.Gaps, "duplicate_or_frozen_mac")
	}
	if b.At.IsZero() {
		m.Gaps = append(m.Gaps, "unknown_observation_time")
	}
	switch s.Kind {
	case Fabric:
		enrichFabric(&m, s, skew)
	case Wireless:
		for _, ap := range s.APs {
			if b.AP != "" && ap.Device == b.Device && ap.Name == b.AP && ap.Status.Usable() && aligned(ap.At, b.At, skew) {
				m.APs = append(m.APs, ap)
			}
		}
		if len(m.APs) == 1 && m.APs[0].State != "" && !strings.EqualFold(m.APs[0].State, "Run") {
			m.Gaps = append(m.Gaps, "ap_not_running")
		}
		if len(m.APs) != 1 {
			m.Gaps = append(m.Gaps, "ap_unresolved")
		}
	}
	return m
}

func apPorts(ap AccessPoint, l *ledger.Ledger, g *topology.Graph, skew time.Duration) []WiredPort {
	mac, _ := swtele.ParseMAC(ap.MAC)
	var direct []WiredPort
	for _, d := range l.Devices() {
		for _, nb := range d.Neighbors {
			hitMAC := !mac.IsZero() && !nb.ChassisMAC.IsZero()
			hitIP := ap.IP.IsValid() && nb.MgmtAddr.IsValid() && !nb.MgmtAddr.IsLinkLocalUnicast()
			if (!hitMAC && !hitIP) || (hitMAC && nb.ChassisMAC != mac) || (hitIP && nb.MgmtAddr != ap.IP) || nb.LocalPort == "" {
				continue
			}
			direct = append(direct, WiredPort{Device: d.Identity.Mgmt, Port: nb.LocalPort, Source: "neighbor", Power: nb.Power, At: d.CollectedAt(swtele.DimNeighbors), Status: d.Coverage.Status(swtele.DimNeighbors)})
		}
	}
	if len(direct) > 0 {
		return direct
	}
	if !mac.IsZero() {
		loc := locate.New(l, g, locate.Options{MaxSkew: skew}).Locate(mac.String())
		if p, ok := loc.Attachment(); ok {
			host, err := netip.ParseAddr(p.Mgmt)
			if err == nil {
				return []WiredPort{{Device: host, Port: p.Interface, Source: "mac_table", Confidence: loc.Confidence, At: l.AddressOwner(host).CollectedAt(swtele.DimMAC), Status: l.AddressOwner(host).Coverage.Status(swtele.DimMAC)}}
			}
		}
	}
	return nil
}

// A positive limit requires two known, contemporaneous source observations.
func aligned(a, b time.Time, skew time.Duration) bool {
	return skew == 0 || (!a.IsZero() && !b.IsZero() && a.Sub(b).Abs() <= skew)
}

func limit(v []time.Duration) time.Duration {
	if len(v) > 0 {
		return v[0]
	}
	return 0
}

func powerOrder(p swtele.AdvertisedPower) int {
	if p != (swtele.AdvertisedPower{}) {
		return 0
	}
	return 1
}
