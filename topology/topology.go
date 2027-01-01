// Package topology derives the physical topology of a ledger from LLDP and
// CDP: links between managed devices, unmanaged neighbors, and the role
// of every port (infrastructure versus edge), which endpoint location
// depends on.
package topology

import (
	"cmp"
	"iter"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"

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
	// Ambiguous marks multiple managed peers on the queried port. LinksOn
	// preserves their individual advertisements and protocol states.
	Ambiguous  bool `json:"ambiguous,omitempty"`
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
	ledger          *ledger.Ledger
	components      map[*swtele.Device]int
	Links           []Link
	roles           map[portKey]Role
	configuredEdges map[portKey]bool
	byDev           map[*swtele.Device][]int // indexes into Links, either end
	byPort          map[portKey][]int        // physical and aggregate observations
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
	g := &Graph{ledger: l, roles: map[portKey]Role{}}
	observations := map[[2]portKey]int{}
	devices := l.Devices()
	var reports int
	for _, d := range devices {
		reports += len(d.Neighbors)
	}
	g.Links = slices.Grow(g.Links, reports)
	ports := make(remotePorts)
	for _, d := range devices {
		g.addNeighbors(ports, d, observations)
	}
	for _, d := range devices {
		markStack(g, d)
		g.indexConfiguredEdges(d)
	}
	g.pair(observations)
	slices.SortFunc(g.Links, func(a, b Link) int {
		if local := cmp.Or(a.A.Device.Identity.Mgmt.Compare(b.A.Device.Identity.Mgmt), cmp.Compare(a.A.Port, b.A.Port)); local != 0 {
			return local
		}
		if a.B.Device != nil && b.B.Device != nil {
			if remote := a.B.Device.Identity.Mgmt.Compare(b.B.Device.Identity.Mgmt); remote != 0 {
				return remote
			}
		} else if a.B.Device != nil {
			return -1
		} else if b.B.Device != nil {
			return 1
		}
		return cmp.Or(cmp.Compare(a.B.Name, b.B.Name), cmp.Compare(a.B.Port, b.B.Port), cmp.Compare(a.Neighbor.ChassisID, b.Neighbor.ChassisID),
			a.Neighbor.MgmtAddr.Compare(b.Neighbor.MgmtAddr))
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

// remotePorts lives only for one graph build. A nil entry records a first
// lookup, so a single MAC-form advertisement needs no per-device index.
type remotePorts map[*swtele.Device]map[swtele.MAC]string

// resolve returns the interface owning a MAC-form port ID. Unknown or
// shared MACs retain the original spelling from the advertisement.
func (ports remotePorts) resolve(remote *swtele.Device, port string) string {
	mac, err := swtele.ParseMAC(port)
	if err != nil {
		return port
	}
	if mac.IsZero() {
		return ""
	}
	index, seen := ports[remote]
	if !seen {
		ports[remote] = nil
		var name string
		for _, i := range remote.Interfaces.All() {
			if i.MAC == mac && portOwner(i) {
				if name != "" {
					return port
				}
				name = i.Name
			}
		}
		return cmp.Or(name, port)
	}
	if index == nil {
		index = make(map[swtele.MAC]string)
		for _, i := range remote.Interfaces.All() {
			if !portOwner(i) || i.MAC.IsZero() {
				continue
			}
			if _, exists := index[i.MAC]; exists {
				index[i.MAC] = "" // Ambiguous even if a third port claims the same MAC.
			} else if i.Name != "" {
				index[i.MAC] = i.Name
			}
		}
		ports[remote] = index
	}
	return cmp.Or(index[mac], port)
}

func portOwner(i *swtele.Interface) bool {
	return i.Kind == swtele.KindPhysical || i.Kind == swtele.KindMgmt
}

func (e End) key() portKey { return portKey{e.Device, swtele.InterfaceKey(e.Port)} }

// remoteID distinguishes conflicting managed ports while collapsing aliases
// and MAC-form port identifiers for the same physical interface.
func (ports remotePorts) remoteID(d *swtele.Device, n swtele.Neighbor) string {
	if d != nil {
		return "dev:" + d.Identity.Mgmt.String() + "/" + swtele.InterfaceKey(ports.resolve(d, n.Port))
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

// SilentEdge reports whether a complete neighbor table without a peer can
// support an edge inference. A trunk can carry uplink traffic even with LLDP
// disabled on its peer. Check the logical interface for physical members too.
// This check does not establish neighbor coverage or observation freshness.
func SilentEdge(d *swtele.Device, port string) bool {
	eligible := func(i *swtele.Interface) bool {
		if i == nil || i.Switching == nil {
			return true
		}
		return i.Switching.Mode == swtele.ModeUnknown || i.Switching.Mode == swtele.ModeAccess
	}
	i := d.Interfaces.Get(port)
	if !eligible(i) {
		return false
	}
	if i != nil && i.Aggregate != "" {
		return eligible(d.Interfaces.Get(i.Aggregate))
	}
	return true
}

// Role returns the role of port on d: infra or stack when the topology
// says so, unused when down, and edge only with neighbor or port evidence.
func (g *Graph) Role(d *swtele.Device, port string) Role {
	d = g.ledger.ViewOf(d)
	key := portKey{d, swtele.InterfaceKey(port)}
	role := g.roles[key]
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
	if role == RoleEdge || d.Coverage.Complete(swtele.DimNeighbors) && SilentEdge(d, port) {
		return RoleEdge
	}
	if g.configuredEdges[key] {
		return RoleEdge
	}
	for _, p := range d.L2.STP.Ports {
		if p.Edge.Or(false) && swtele.InterfaceKey(p.Port) == key.port {
			return RoleEdge
		}
	}
	return RoleUnknown
}

// LinksOf returns the links with an end on d, as seen from d.
func (g *Graph) LinksOf(d *swtele.Device) []Link {
	d = g.ledger.ViewOf(d)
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

// LinksOn yields all observations for a port, including its aggregate members.
func (g *Graph) LinksOn(d *swtele.Device, port string) iter.Seq[Link] {
	d = g.ledger.ViewOf(d)
	return func(yield func(Link) bool) {
		for _, index := range g.byPort[portKey{d, swtele.InterfaceKey(port)}] {
			l := g.Links[index]
			if l.A.Device != d {
				l = l.Reversed()
			}
			if !yield(l) {
				return
			}
		}
	}
}

// Peer returns a managed endpoint when present. Evidence of an unobserved
// managed peer takes precedence over advertisements from unmanaged equipment.
func (g *Graph) Peer(d *swtele.Device, port string) (End, bool) {
	d = g.ledger.ViewOf(d)
	var found End
	ok := false
	for _, index := range g.byPort[portKey{d, swtele.InterfaceKey(port)}] {
		link := &g.Links[index]
		far := link.B
		if link.A.Device != d {
			far = link.A
		}
		if far.Device != nil {
			if found.Device != nil && found.key() != far.key() {
				return End{Ambiguous: true}, true
			}
			found, ok = far, true
			continue
		}
		if !ok || found.Device == nil && !found.Unobserved && far.Unobserved {
			found, ok = far, true
		}
	}
	return found, ok
}

// Connected reports reachability through reciprocal neighbor links.
func (g *Graph) Connected(a, b *swtele.Device) bool {
	a, b = g.ledger.ViewOf(a), g.ledger.ViewOf(b)
	return a != nil && b != nil && (a == b || g.components[a] != 0 && g.components[a] == g.components[b])
}

// indexConfiguredEdges records only the fallback evidence. Keeping it apart
// from neighbor roles avoids propagating a configured edge to aggregate members.
func (g *Graph) indexConfiguredEdges(d *swtele.Device) {
	if d.Coverage.Complete(swtele.DimNeighbors) || !d.Coverage.Complete(swtele.DimConfig) || !ledger.ObservedConfig(d) {
		return
	}
	for key, cfg := range d.Config.PortIndex() {
		if cfg == nil || !cfg.Edge.Or(false) && cfg.Mode != swtele.ModeAccess {
			continue
		}
		if g.configuredEdges == nil {
			g.configuredEdges = make(map[portKey]bool)
		}
		g.configuredEdges[portKey{d, key}] = true
	}
}

// Only ports with multiple advertisements need their remote systems
// compared; most ports on an access switch have a single neighbor.
func (g *Graph) addNeighbors(ports remotePorts, d *swtele.Device, observations map[[2]portKey]int) {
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
			s.observe(earlier.Protocol, ports.remoteID(g.ledger.Remote(earlier), earlier))
		}
		s.observe(n.Protocol, ports.remoteID(g.ledger.Remote(n), n))
	}
	for _, n := range d.Neighbors {
		r := g.ledger.Remote(n)
		shared := false
		if segments != nil {
			if s := segments[swtele.InterfaceKey(n.LocalPort)]; s != nil {
				id := ports.remoteID(r, n)
				shared = s.manyLLDP || !strings.EqualFold(n.Protocol, "lldp") && (s.manyCDP || s.lldp != "" && s.lldp != id)
			}
		}
		g.add(d, n, r, shared, observations, ports)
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
	g.byPort = make(map[portKey][]int, len(g.Links))
	parents := map[portKey][]portKey{}
	for _, d := range devices {
		for _, a := range d.Aggregates {
			aggregate := portKey{d, swtele.InterfaceKey(a.Name)}
			for _, m := range a.Members {
				k := portKey{d, swtele.InterfaceKey(m.Port)}
				if !slices.Contains(parents[k], aggregate) {
					parents[k] = append(parents[k], aggregate)
				}
			}
		}
		for _, i := range d.Interfaces.All() {
			if i.Aggregate == "" {
				continue
			}
			k, aggregate := portKey{d, i.Key()}, portKey{d, swtele.InterfaceKey(i.Aggregate)}
			if !slices.Contains(parents[k], aggregate) {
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
	g.byPort[k] = append(g.byPort[k], i)
	for _, aggregate := range parents[k] {
		if aggregate != k {
			g.byPort[aggregate] = append(g.byPort[aggregate], i)
		}
	}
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
func (g *Graph) add(d *swtele.Device, n swtele.Neighbor, remote *swtele.Device, shared bool, observations map[[2]portKey]int, ports remotePorts) {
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
	far := End{Device: remote, Port: ports.resolve(remote, n.Port)}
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
		if prev.State == Shared && !shared {
			g.Links[i] = link
		} else if prev.State == link.State {
			if !prev.Neighbor.PVID.OK && n.PVID.OK {
				link.Neighbor = link.Neighbor.WithProtocolsOf(prev.Neighbor)
				g.Links[i] = link
			} else {
				g.Links[i].Neighbor = prev.Neighbor.WithProtocolsOf(n)
			}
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
