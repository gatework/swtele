// Package topology derives the physical topology of a ledger from LLDP and
// CDP: links between managed devices, unmanaged neighbors, and the role
// of every port (infrastructure versus edge), which endpoint location
// depends on.
package topology

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// State classifies a link.
type State string

// Link states.
const (
	// Confirmed links are advertised from both ends.
	Confirmed State = "confirmed"
	// OneWay links are seen from one end only.
	OneWay State = "one_way"
	// Unmanaged links end at a device outside the ledger.
	Unmanaged State = "unmanaged"
	// Unobserved is a known managed neighbor without evidence in this query.
	Unobserved State = "unobserved"
	// Shared links are seen on a port with several neighbors: a hub or an
	// unmanaged switch forwards LLDP between them, so no end is adjacent.
	Shared State = "shared"
)

// End is one side of a link.
type End struct {
	Unobserved bool `json:"unobserved,omitempty"`
	Device     *swtele.Device
	// Name is the remote system name when Device is nil.
	Name string
	Port string
}

// Link is a cable between two ports.
type Link struct {
	A, B     End
	State    State
	Neighbor swtele.Neighbor // advertisement at A, empty if only B saw the link
	reverse  swtele.Neighbor // advertisement at B
}

// Reversed returns the view from the opposite end, including its own advertisement.
func (l Link) Reversed() Link {
	l.A, l.B = l.B, l.A
	l.Neighbor, l.reverse = l.reverse, l.Neighbor
	return l
}

// ConfirmedWith reports whether the ports are reciprocal and both devices
// have complete neighbor data and the dimensions needed for a comparison.
func (l Link) ConfirmedWith(dims ...evidence.Dimension) bool {
	return l.State == Confirmed && l.A.Device != nil && l.B.Device != nil &&
		l.A.Device.Coverage.Complete(swtele.DimNeighbors) && l.B.Device.Coverage.Complete(swtele.DimNeighbors) &&
		l.A.Device.Coverage.Complete(dims...) && l.B.Device.Coverage.Complete(dims...)
}

// Role classifies a port.
type Role string

// Port roles.
const (
	RoleEdge    Role = "edge"    // faces endpoints
	RoleInfra   Role = "infra"   // faces another managed or network device
	RoleStack   Role = "stack"   // IRF, vPC peer-link, overlay
	RoleUnused  Role = "unused"  // down
	RoleUnknown Role = "unknown" // no neighbor coverage or access-port evidence
)

// Graph is the topology of one ledger.
type Graph struct {
	Links []Link
	roles map[portKey]Role
	byDev map[*swtele.Device][]int // indexes into Links, either end
}

type portKey struct {
	dev  *swtele.Device
	port string
}

// infraCapabilities are LLDP/CDP capabilities of network devices; a port
// facing one is infrastructure even when the device is not in the ledger.
// infraCapabilities name network devices; "s" is the CDP Switch code
// (LLDP Station is handled by hostAdapter).
var infraCapabilities = []string{"bridge", "router", "switch", "b", "r", "s"}

// Build derives the graph of l.
func Build(l *ledger.Ledger) *Graph {
	g := &Graph{roles: map[portKey]Role{}}
	observations := map[[2]portKey]int{}
	devices := l.Devices()
	for _, d := range devices {
		shared := sharedSegments(l, d)
		for _, n := range d.Neighbors {
			g.add(l, d, n, shared(n), observations)
		}
	}
	for _, d := range devices {
		markStack(g, d)
	}
	g.pair(observations)
	slices.SortFunc(g.Links, func(a, b Link) int {
		return cmp.Or(a.A.Device.Identity.Mgmt.Compare(b.A.Device.Identity.Mgmt), cmp.Compare(a.A.Port, b.A.Port))
	})
	g.byDev = map[*swtele.Device][]int{}
	for i, k := range g.Links {
		g.byDev[k.A.Device] = append(g.byDev[k.A.Device], i)
		if k.B.Device != nil && k.B.Device != k.A.Device {
			g.byDev[k.B.Device] = append(g.byDev[k.B.Device], i)
		}
	}
	return g
}

// sharedSegments returns a predicate telling which advertisements of d
// cross a shared segment. Bridges never forward LLDP nearest-bridge
// frames, so an LLDP neighbor is adjacent unless its port sees several
// systems; CDP crosses non-Cisco switches, so a CDP neighbor is adjacent
// only when its port has no other system.
func sharedSegments(l *ledger.Ledger, d *swtele.Device) func(swtele.Neighbor) bool {
	lldp, cdp := map[string]map[string]bool{}, map[string]map[string]bool{}
	for _, n := range d.Neighbors {
		k := swtele.InterfaceKey(n.LocalPort)
		m := cdp
		if strings.EqualFold(n.Protocol, "lldp") {
			m = lldp
		}
		if m[k] == nil {
			m[k] = map[string]bool{}
		}
		m[k][remoteID(l, n)] = true
	}
	return func(n swtele.Neighbor) bool {
		k := swtele.InterfaceKey(n.LocalPort)
		if len(lldp[k]) > 1 {
			return true
		}
		if strings.EqualFold(n.Protocol, "lldp") {
			return false
		}
		return len(cdp[k]) > 1 || len(lldp[k]) > 0 && !lldp[k][remoteID(l, n)]
	}
}

// MarkUnobserved marks links toward a known managed device outside the evidence
// set. Its identity establishes scope, never a reciprocal advertisement or port state.
func (g *Graph) MarkUnobserved(known func(swtele.Neighbor) bool) {
	for i := range g.Links {
		link := &g.Links[i]
		if link.State == Unmanaged && known(link.Neighbor) {
			link.State, link.B.Unobserved = Unobserved, true
			g.mark(link.A.Device, link.A.Port, RoleInfra)
		}
	}
}

// remotePort resolves a port ID advertised as a MAC address (Comware
// management ports, some servers) to the remote interface owning it.
func remotePort(remote *swtele.Device, port string) string {
	mac, err := swtele.ParseMAC(port)
	if err != nil {
		return port
	}
	if mac.IsZero() {
		return ""
	}
	var name string
	for _, i := range remote.Interfaces.All() {
		if i.MAC == mac && (i.Kind == swtele.KindPhysical || i.Kind == swtele.KindMgmt) {
			if name != "" {
				return port // more than one interface owns this port ID
			}
			name = i.Name
		}
	}
	return cmp.Or(name, port)
}

func (e End) key() portKey { return portKey{e.Device, swtele.InterfaceKey(e.Port)} }

// remoteID identifies the system behind an advertisement.
func remoteID(l *ledger.Ledger, n swtele.Neighbor) string {
	if d := l.Remote(n); d != nil {
		return "dev:" + d.Identity.Mgmt.String()
	}
	if k := ledger.NameKey(n.System); k != "" {
		return "name:" + k
	}
	return "chassis:" + strings.ToLower(n.ChassisID)
}

func unmanagedRole(n swtele.Neighbor) Role {
	if hostAdapter(n) {
		return RoleEdge
	}
	for _, c := range n.Capabilities {
		if slices.Contains(infraCapabilities, strings.ToLower(strings.TrimSpace(c))) {
			return RoleInfra
		}
	}
	if n.Platform != "" && !strings.Contains(strings.ToLower(n.Platform), "phone") {
		return RoleInfra
	}
	return RoleUnknown
}

// hostAdapter reports a server NIC speaking LLDP: firmware agents
// advertise the adapter model, not a network platform.
func hostAdapter(n swtele.Neighbor) bool {
	// IP phones bridge the PC behind them but are endpoints.
	if slices.ContainsFunc(n.Capabilities, func(c string) bool {
		c = strings.ToLower(strings.TrimSpace(c))
		return c == "telephone" || c == "phone" || strings.EqualFold(n.Protocol, "lldp") && c == "t"
	}) && !slices.ContainsFunc(n.Capabilities, func(c string) bool { return strings.EqualFold(strings.TrimSpace(c), "router") }) {
		return true
	}
	// LLDP "S" is Station (CDP "S" is Switch): a neighbor advertising
	// only that is an end host.
	if strings.EqualFold(n.Protocol, "lldp") && len(n.Capabilities) > 0 && !slices.ContainsFunc(n.Capabilities, func(c string) bool {
		c = strings.ToLower(strings.TrimSpace(c))
		return c != "s" && c != "station" && c != "station only"
	}) {
		return true
	}
	desc := strings.ToLower(n.System + " " + n.Platform + " " + n.SysDesc)
	for _, k := range []string{"adapter", "ethernet controller", "network connection", "converged network", " nic "} {
		if strings.Contains(desc, k) {
			return !slices.ContainsFunc(n.Capabilities, func(c string) bool {
				c = strings.ToLower(strings.TrimSpace(c))
				return c == "router" || c == "wlan access point"
			})
		}
	}
	return false
}

// markStack marks IRF ports and aggregates whose members face other
// network devices.
func markStack(g *Graph, d *swtele.Device) {
	if d.Stack != nil {
		for _, s := range d.Stack.Links {
			g.mark(d, s.Interface, RoleStack)
		}
	}
	for _, i := range d.Interfaces.All() {
		if i.Kind == swtele.KindTunnel {
			g.mark(d, i.Name, RoleStack)
		}
	}
	for _, a := range d.Aggregates {
		for _, m := range a.Members {
			if r := g.roles[portKey{d, swtele.InterfaceKey(m.Port)}]; r == RoleInfra || r == RoleStack {
				g.mark(d, a.Name, r)
			}
		}
	}
}

// Role returns the role of port on d: infra or stack when the topology
// says so, unused when down, and edge only with neighbor or port evidence.
func (g *Graph) Role(d *swtele.Device, port string) Role {
	role := g.roles[portKey{d, swtele.InterfaceKey(port)}]
	if role == RoleInfra || role == RoleStack {
		return role
	}
	k := strings.ToLower(port)
	if strings.HasPrefix(k, "nve") || strings.HasPrefix(k, "peer-link") || strings.HasPrefix(k, "sup-eth") || strings.HasPrefix(k, "vpc peer") {
		return RoleStack
	}
	if i := d.Interfaces.Get(port); i != nil {
		if i.Aggregate != "" {
			if r, ok := g.roles[portKey{d, swtele.InterfaceKey(i.Aggregate)}]; ok {
				return r
			}
		}
		if i.Oper == swtele.StateDown {
			return RoleUnused
		}
		if i.Switching != nil && i.Switching.Mode == swtele.ModeAccess {
			return RoleEdge
		}
	}
	if role == RoleEdge || d.Coverage.Status(swtele.DimNeighbors).Complete() {
		return RoleEdge
	}
	if cfg := d.Config.Port(port); cfg != nil && (cfg.Edge.Or(false) || cfg.Mode == swtele.ModeAccess) {
		return RoleEdge
	}
	for _, p := range d.L2.STP.Ports {
		if p.Edge.Or(false) && swtele.InterfaceKey(p.Port) == swtele.InterfaceKey(port) {
			return RoleEdge
		}
	}
	return RoleUnknown
}

// LinksOf returns the links with an end on d, as seen from d.
func (g *Graph) LinksOf(d *swtele.Device) []Link {
	var out []Link
	for _, n := range g.byDev[d] {
		l := g.Links[n]
		switch {
		case l.A.Device == d:
			out = append(out, l)
		case l.B.Device == d:
			out = append(out, l.Reversed())
		}
	}
	return out
}

// Peer returns the far end of the link on port of d. For an aggregate it
// is the far end of its first member with a link, preferring a managed
// device.
func (g *Graph) Peer(d *swtele.Device, port string) (End, bool) {
	ports := map[string]bool{swtele.InterfaceKey(port): true}
	if a := d.Aggregate(port); a != nil {
		for _, m := range a.Members {
			ports[swtele.InterfaceKey(m.Port)] = true
		}
	}
	var found End
	ok := false
	for _, index := range g.byDev[d] {
		link := &g.Links[index]
		local, far := link.A, link.B
		if local.Device != d {
			local, far = far, local
		}
		if !ports[swtele.InterfaceKey(local.Port)] {
			continue
		}
		if far.Device != nil {
			return far, true
		}
		found, ok = far, true
	}
	return found, ok
}

// pair joins advertisements only when both devices name the same pair
// of ports. One end seeing a shared segment rules out direct adjacency.
func (g *Graph) pair(observations map[[2]portKey]int) {
	paired := make([]bool, len(g.Links))
	links := g.Links[:0]
	for i, link := range g.Links {
		if paired[i] {
			continue
		}
		a, b := link.A.key(), link.B.key()
		if j, ok := observations[[2]portKey{b, a}]; ok && a.port != "" && b.port != "" {
			back := g.Links[j]
			link.reverse = back.Neighbor
			if link.State == Shared || back.State == Shared {
				link.State = Shared
			} else {
				link.State = Confirmed
			}
			paired[j] = true
		}
		links = append(links, link)
	}
	g.Links = links
}

func (g *Graph) mark(d *swtele.Device, port string, r Role) {
	k := portKey{d, swtele.InterfaceKey(port)}
	if k.port == "" || g.roles[k] == RoleStack || g.roles[k] == RoleInfra && r == RoleEdge {
		return
	}
	g.roles[k] = r
}

// add records the link one advertisement of d describes.
func (g *Graph) add(l *ledger.Ledger, d *swtele.Device, n swtele.Neighbor, shared bool, observations map[[2]portKey]int) {
	local := End{Device: d, Port: n.LocalPort}
	remote := l.Remote(n)
	switch remote {
	case nil:
		g.Links = append(g.Links, Link{A: local, B: End{Name: n.System, Port: n.Port}, State: Unmanaged, Neighbor: n})
		if role := unmanagedRole(n); role != RoleUnknown {
			g.mark(d, n.LocalPort, role)
		}
		return
	case d:
		g.mark(d, n.LocalPort, RoleStack)
		return
	}
	far := End{Device: remote, Port: remotePort(remote, n.Port)}
	g.mark(d, local.Port, RoleInfra)
	g.mark(remote, far.Port, RoleInfra)
	link := Link{A: local, B: far, State: OneWay, Neighbor: n}
	if shared {
		link.State = Shared
	}
	key := [2]portKey{local.key(), far.key()}
	if i, ok := observations[key]; ok {
		// A direct advertisement takes precedence over a relayed one.
		// Of equivalent records keep the one with an advertised PVID.
		prev := g.Links[i]
		if prev.State == Shared && !shared || prev.State == link.State && !prev.Neighbor.PVID.OK && n.PVID.OK {
			g.Links[i] = link
		}
		return
	}
	observations[key] = len(g.Links)
	g.Links = append(g.Links, link)
}
