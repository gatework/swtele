package overlay

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"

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
	// Ports retains competing observations, including unconfirmed ones.
	// Only proven ports are eligible for a downstream walk.
	proofs    []leafProof
	Kind      Kind          `json:"kind"`
	DualHomed bool          `json:"dual_homed,omitempty"`
	VPC       *VPCProof     `json:"vpc_proof,omitempty"`
	Owners    []netip.Addr  `json:"vtep_owners,omitempty"`
	Ports     []Binding     `json:"local_ports,omitempty"`
	APs       []AccessPoint `json:"access_points,omitempty"`
	APPorts   []WiredPort   `json:"ap_ports,omitempty"`
	Gaps      []string      `json:"gaps,omitempty"`
}

type leafProof struct {
	port   int
	window topology.Window
}

// Result preserves competing addresses, attachments and routing scopes.
type Result struct {
	// Available only during live correlation against this exact ledger.
	wires     *locate.Locator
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
	for _, s := range snaps {
		if scope.Origin != "" && scope.Origin != s.Origin {
			continue
		}
		for _, b := range s.Bindings {
			b = atScope(b, skew)
			if !matches(b) || !b.Status.Usable() || (scope.VRF != "" && scope.VRF != b.VRF) || (scope.VLAN != 0 && scope.VLAN != b.VLAN) || (scope.VNI != 0 && scope.VNI != b.VNI) {
				continue
			}
			b.Origin = s.Origin
			r.Matches = append(r.Matches, enrichedMatch(&s, b, skew))
		}
	}
	r.Ambiguous = ambiguous(r.Matches)
	if len(r.Matches) == 0 {
		r.Gaps = append(r.Gaps, "no_matching_observation")
	}
	return r
}

// EndpointGroups partitions external observations by the fields retained in
// endpoint history. Source and VNI conflicts within a group remain ambiguous.
func (r Result) EndpointGroups() []Result {
	if len(r.Matches) <= 1 {
		if len(r.Matches) == 0 {
			return nil
		}
		return []Result{r}
	}
	matches := slices.Clone(r.Matches)
	slices.SortFunc(matches, func(a, b Match) int {
		return cmp.Or(cmp.Compare(a.VRF, b.VRF), cmp.Compare(a.VLAN, b.VLAN), cmp.Compare(a.MAC, b.MAC),
			cmp.Compare(a.Origin, b.Origin), cmp.Compare(a.VNI, b.VNI), a.Device.Compare(b.Device),
			cmp.Compare(a.AP, b.AP), cmp.Compare(a.SSID, b.SSID), a.Remote.Compare(b.Remote), cmp.Compare(a.Port, b.Port), a.At.Compare(b.At))
	})
	var groups []Result
	for i := 0; i < len(matches); {
		first := matches[i]
		j := i + 1
		for j < len(matches) && matches[j].VRF == first.VRF && matches[j].VLAN == first.VLAN && matches[j].MAC == first.MAC {
			j++
		}
		// Other MACs in the same network compete for this address.
		competing := i > 0 && matches[i-1].VRF == first.VRF && matches[i-1].VLAN == first.VLAN ||
			j < len(matches) && matches[j].VRF == first.VRF && matches[j].VLAN == first.VLAN
		group := matches[i:j:j]
		groups = append(groups, Result{wires: r.wires, Matches: group, Ambiguous: competing || ambiguous(group)})
		i = j
	}
	return groups
}

func ambiguous(matches []Match) bool {
	for _, m := range matches {
		first := matches[0]
		if m.Kind != first.Kind || m.Kind == Wireless && m.Device != first.Device ||
			m.Origin != first.Origin || m.VRF != first.VRF || m.MAC != first.MAC || m.VNI != first.VNI ||
			m.VNI == 0 && m.VLAN != first.VLAN || m.SSID != first.SSID || m.AP != first.AP {
			return true
		}
	}
	return contested(matches)
}

// A unique MAC does not guarantee a unique attachment. Confirmed member
// ports of the same multi-chassis bundle count as one site.
func contested(matches []Match) bool {
	if competingRemotes(matches) {
		return true
	}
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
		if m.conflicted() {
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

// Multiple VTEP addresses may point to the same port or vPC. An
// unresolved address cannot be dismissed just because it supplied no port.
func competingRemotes(matches []Match) bool {
	remotes := map[netip.Addr]bool{}
	local := false
	for _, m := range matches {
		local = local || m.Local
		if m.Remote.IsValid() {
			remotes[m.Remote] = remotes[m.Remote] || len(m.proofs) != 0
		}
	}
	if len(remotes) > 1 || local {
		for _, proven := range remotes {
			if !proven {
				return true
			}
		}
	}
	return false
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

func leafOwners(m *Match, s *Snapshot, skew time.Duration) (owners map[netip.Addr]time.Time, peerAt time.Time, peerConfirmed bool) {
	owner := map[netip.Addr]time.Time{}
	peerConfirmed = !m.Remote.IsValid()
	if m.Remote.IsValid() {
		for _, v := range s.VTEPs {
			if v.Status.Complete() && aligned(m.At, v.At, skew) && (v.Address == m.Remote || v.Primary == m.Remote) {
				owner[v.Device] = v.At
			}
		}
		for host := range owner {
			m.Owners = append(m.Owners, host)
		}
		slices.SortFunc(m.Owners, netip.Addr.Compare)
		if len(owner) == 0 {
			m.Gaps = append(m.Gaps, "unknown_vtep_owner")
		}
		up := slices.IndexFunc(s.Peers, func(p Peer) bool {
			return p.Device == m.Device && p.Address == m.Remote && p.Status.Complete() && aligned(m.At, p.At, skew) && strings.EqualFold(p.State, "up")
		})
		if up < 0 {
			m.Gaps = append(m.Gaps, "nve_peer_unconfirmed")
		} else {
			peerAt, peerConfirmed = s.Peers[up].At, true
		}
	} else if m.Local {
		owner[m.Device] = m.At
	}
	return owner, peerAt, peerConfirmed
}

func enrichFabric(m *Match, s *Snapshot, skew time.Duration) {
	owner, peerAt, peerConfirmed := leafOwners(m, s, skew)
	for _, p := range s.Bindings {
		p = atScope(p, skew)
		ownerAt, ok := owner[p.Device]
		if !ok || !p.Local || p.Port == "" || !p.Status.Usable() || p.MAC != m.MAC ||
			!sameDomain(m.Binding, p) || p.IP.IsValid() && m.IP.IsValid() && m.IP != p.IP {
			continue
		}
		if !aligned(m.At, p.At, skew) {
			continue
		}
		m.Ports = append(m.Ports, p)
		if window, ok := leafWindow(m.Binding, p, ownerAt, peerAt, skew); ok && peerConfirmed && p.Status.Complete() && m.Status.Complete() {
			m.proofs = append(m.proofs, leafProof{port: len(m.Ports) - 1, window: window})
		}
	}
	if len(owner) > 1 {
		m.VPC = proveVPC(m, s, skew)
		m.DualHomed = m.VPC != nil
		if !m.DualHomed {
			m.Gaps = append(m.Gaps, "dual_homing_unconfirmed")
		}
	}
	if len(m.proofs) == 0 {
		m.Gaps = append(m.Gaps, "local_port_unconfirmed")
	}
}

// Each confirmed leaf needs its own interval. Tenant mappings, the VTEP
// owner, the remote adjacency and both bindings must fit together.
func leafWindow(route, port Binding, ownerAt, peerAt time.Time, skew time.Duration) (topology.Window, bool) {
	if skew <= 0 {
		return topology.Window{First: port.At, Last: port.At}, true
	}
	var w topology.Window
	var ok bool
	for _, b := range [...]Binding{route, port} {
		if w, ok = w.Add(b.At, skew); !ok {
			return w, false
		}
		if b.VNI != 0 {
			if w, ok = w.Add(b.VNIAt, skew); !ok {
				return w, false
			}
		}
		if b.VRF != "" {
			if w, ok = w.Add(b.VRFAt, skew); !ok {
				return w, false
			}
		}
	}
	if route.Remote.IsValid() {
		if w, ok = w.Add(ownerAt, skew); !ok {
			return w, false
		}
		return w.Add(peerAt, skew)
	}
	return w, true
}

// AttachAPs resolves AP uplinks using chassis MAC or management IP from LLDP/CDP.
// When neither is reported by neighbors it falls back to the wired MAC location.
// All competing attachments are retained.
func AttachAPs(r *Result, l *ledger.Ledger, g *topology.Graph, maxSkew ...time.Duration) {
	APAttachments(l, g, limit(maxSkew))(r)
}

// APAttachments resolves AP uplinks for one immutable batch. Repeated client
// sessions in a sequential batch query reuse candidates with independent time checks.
func APAttachments(l *ledger.Ledger, g *topology.Graph, skew time.Duration) func(*Result) {
	type identity struct {
		ip  netip.Addr
		mac string
	}
	cache := map[identity][]WiredPort{}
	wires := locate.New(l, g, locate.Options{MaxSkew: skew})
	return func(r *Result) {
		if r == nil || l == nil || g == nil {
			return
		}
		r.wires = wires
		attachAPs(r, skew, func(ap AccessPoint) []WiredPort {
			key := identity{ap.IP, ap.MAC}
			candidates, known := cache[key]
			if !known {
				candidates = apPorts(ap, l, g, skew)
				cache[key] = candidates
			}
			return candidates
		})
	}
}

func attachAPs(r *Result, skew time.Duration, lookup func(AccessPoint) []WiredPort) {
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
			for _, p := range lookup(ap) {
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
	if m.conflicted() {
		m.Gaps = append(m.Gaps, "duplicate_or_frozen_mac")
	}
	return m
}

func conflictedMAC(b Binding) bool {
	return strings.Contains(b.Flags, "Dup") || strings.Contains(b.Flags, "PF")
}

func (m *Match) conflicted() bool {
	return conflictedMAC(m.Binding) || slices.ContainsFunc(m.Ports, conflictedMAC)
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
