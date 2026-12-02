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
	components map[*swtele.Device]int
	Links      []Link
	roles      map[portKey]Role
	byDev      map[*swtele.Device][]int // indexes into Links, either end
	peers      map[portKey]int          // preferred link index for either end or an aggregate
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
	var reports int
	for _, d := range devices {
		reports += len(d.Neighbors)
	}
	g.Links = slices.Grow(g.Links, reports)
	for _, d := range devices {
		g.addNeighbors(l, d, observations)
	}
	for _, d := range devices {
		markStack(g, d)
	}
	g.pair(observations)
	slices.SortFunc(g.Links, func(a, b Link) int {
		return cmp.Or(a.A.Device.Identity.Mgmt.Compare(b.A.Device.Identity.Mgmt), cmp.Compare(a.A.Port, b.A.Port))
	})
	g.MarkUnobserved(l.KnownNeighbor)
	g.indexLinks(devices)
	g.components = g.connectedComponents(devices)
	return g
}

// Multiple LLDP systems on a port indicate a shared medium. A CDP
// advertisement can also cross a switch and reach a different LLDP system.
type segment struct {
	lldp, cdp         string
	manyLLDP, manyCDP bool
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
func remoteID(d *swtele.Device, n swtele.Neighbor) string {
	if d != nil {
		return "dev:" + d.Identity.Mgmt.String()
	}
	if k := swtele.HostnameKey(n.System); k != "" {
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

// Peer returns the far end on port, including links on aggregate members.
func (g *Graph) Peer(d *swtele.Device, port string) (End, bool) {
	i, ok := g.peers[portKey{d, swtele.InterfaceKey(port)}]
	if !ok {
		return End{}, false
	}
	link := &g.Links[i]
	if link.A.Device == d {
		return link.B, true
	}
	return link.A, true
}

// Connected reports reachability through reciprocal neighbor links.
func (g *Graph) Connected(a, b *swtele.Device) bool {
	return a != nil && b != nil && (a == b || g.components[a] != 0 && g.components[a] == g.components[b])
}

// Only ports with multiple advertisements need their remote systems
// compared; most ports on an access switch have a single neighbor.
func (g *Graph) addNeighbors(l *ledger.Ledger, d *swtele.Device, observations map[[2]portKey]int) {
	first := make(map[string]int, len(d.Neighbors))
	var segments map[string]*segment
	for i, n := range d.Neighbors {
		k := swtele.InterfaceKey(n.LocalPort)
		j, seen := first[k]
		if !seen {
			first[k] = i
			continue
		}
		if segments == nil {
			segments = map[string]*segment{}
		}
		s := segments[k]
		if s == nil {
			s = &segment{}
			segments[k] = s
			earlier := d.Neighbors[j]
			s.observe(earlier.Protocol, remoteID(l.Remote(earlier), earlier))
		}
		s.observe(n.Protocol, remoteID(l.Remote(n), n))
	}
	for _, n := range d.Neighbors {
		r := l.Remote(n)
		shared := false
		if segments != nil {
			if s := segments[swtele.InterfaceKey(n.LocalPort)]; s != nil {
				id := remoteID(r, n)
				shared = s.manyLLDP || !strings.EqualFold(n.Protocol, "lldp") && (s.manyCDP || s.lldp != "" && s.lldp != id)
			}
		}
		g.add(d, n, r, shared, observations)
	}
}

func (s *segment) observe(protocol, id string) {
	if strings.EqualFold(protocol, "lldp") {
		s.manyLLDP = s.manyLLDP || s.lldp != "" && s.lldp != id
		s.lldp = id
	} else {
		s.manyCDP = s.manyCDP || s.cdp != "" && s.cdp != id
		s.cdp = id
	}
}

// indexLinks keeps indexes into Links so that MarkUnobserved's later
// updates are visible to both direct and aggregate peer lookups.
func (g *Graph) indexLinks(devices []*swtele.Device) {
	g.byDev = make(map[*swtele.Device][]int, len(devices))
	g.peers = make(map[portKey]int, len(g.Links))
	parents := map[portKey][]portKey{}
	for _, d := range devices {
		for _, a := range d.Aggregates {
			aggregate := portKey{d, swtele.InterfaceKey(a.Name)}
			for _, m := range a.Members {
				k := portKey{d, swtele.InterfaceKey(m.Port)}
				parents[k] = append(parents[k], aggregate)
			}
		}
	}
	for i := range g.Links {
		link := &g.Links[i]
		g.indexEnd(link.A, i, parents)
		if link.B.Device != nil && link.B.Device != link.A.Device {
			g.indexEnd(link.B, i, parents)
		}
	}
}

func (g *Graph) indexEnd(e End, i int, parents map[portKey][]portKey) {
	g.byDev[e.Device] = append(g.byDev[e.Device], i)
	k := e.key()
	g.indexPeer(k, i)
	for _, aggregate := range parents[k] {
		g.indexPeer(aggregate, i)
	}
}

// In graph order, the first managed peer wins. Until one is found, keep
// the last unmanaged advertisement.
func (g *Graph) indexPeer(k portKey, i int) {
	if previous, ok := g.peers[k]; ok && g.Links[previous].B.Device != nil {
		return
	}
	g.peers[k] = i
}

// pair joins advertisements only when both devices name the same pair
// of ports. One end seeing a shared segment rules out direct adjacency.
func (g *Graph) pair(observations map[[2]portKey]int) {
	if len(g.Links) == 0 {
		g.Links = nil
		return
	}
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
func (g *Graph) add(d *swtele.Device, n swtele.Neighbor, remote *swtele.Device, shared bool, observations map[[2]portKey]int) {
	local := End{Device: d, Port: n.LocalPort}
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

func (g *Graph) connectedComponents(devices []*swtele.Device) map[*swtele.Device]int {
	groups := make(map[*swtele.Device]int, len(devices))
	for i, root := range devices {
		if groups[root] != 0 {
			continue
		}
		id := i + 1
		groups[root] = id
		queue := []*swtele.Device{root}
		for len(queue) > 0 {
			d := queue[0]
			queue = queue[1:]
			for _, idx := range g.byDev[d] {
				k := g.Links[idx]
				if k.State != Confirmed {
					continue
				}
				next := k.B.Device
				if next == d {
					next = k.A.Device
				}
				if next != nil && groups[next] == 0 {
					groups[next] = id
					queue = append(queue, next)
				}
			}
		}
	}
	return groups
}
