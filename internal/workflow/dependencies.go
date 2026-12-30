package workflow

import (
	"cmp"
	"slices"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
	"github.com/gatework/swtele/topology"
)

// NetworkScope pins every row to the same publication and device incarnation.
type NetworkScope struct {
	Batch     string   `json:"batch"`
	Mgmt      string   `json:"mgmt,omitempty"`
	DeviceKey string   `json:"device_key"`
	Port      string   `json:"port,omitempty"`
	Gaps      []string `json:"gaps,omitempty"`
}

// ResultStatus applies to every page, including pages without individual gaps.
func (s NetworkScope) ResultStatus() string {
	if len(s.Gaps) != 0 {
		return "partial"
	}
	return "ok"
}

func networkGap(s *NetworkScope, code string) {
	if !slices.Contains(s.Gaps, code) {
		s.Gaps = append(s.Gaps, code)
	}
}

func (v *View) networkScope(d *swtele.Device, port string) NetworkScope {
	return NetworkScope{Batch: v.Ledger.Batch, Mgmt: d.Identity.Mgmt.String(), DeviceKey: swtele.ObservationKey(d.Identity), Port: port}
}

// NetworkEnd records a managed endpoint and the time of its own advertisement.
type NetworkEnd struct {
	ObservationRef
	Role string `json:"role,omitempty"`
}

// Cache per-device claims for this walk. A core can have thousands of links
// with the same neighbor receipt and device identity.
type networkEvidence struct {
	index  *MeasurementIndex
	claims map[*swtele.Device]ObservationRef
}

func (v *View) networkEvidence() networkEvidence {
	return networkEvidence{v.Measurements(), map[*swtele.Device]ObservationRef{}}
}

func (n networkEvidence) end(e topology.End) NetworkEnd {
	r, ok := n.claims[e.Device]
	if !ok {
		r = n.index.Ref(e.Device, "", swtele.DimNeighbors)
		n.claims[e.Device] = r
	}
	r.Port = e.Port
	return NetworkEnd{ObservationRef: r, Role: e.Device.Identity.Role}
}

// Dependency is an observed physical link. Only the direction is inferred
// from inventory roles. A confirmed cable does not establish forwarding.
type Dependency struct {
	From      NetworkEnd `json:"from"`
	To        NetworkEnd `json:"to"`
	Depth     int        `json:"depth"`
	State     string     `json:"state"`
	Direction string     `json:"direction"`
}

// DependencyReport describes a bounded walk from the requested root.
type DependencyReport struct {
	NetworkScope

	Items []Dependency `json:"items"`
}

const maxNetworkItems = 4096

type networkHop struct {
	device *swtele.Device
	depth  int
	window topology.Window
}

func linkDirection(l topology.Link) string {
	switch priority.CompareTier(l.A.Device, l.B.Device) {
	case -1:
		return "upstream"
	case 1:
		return "downstream"
	default:
		return "unknown"
	}
}

// A competing advertisement at either endpoint invalidates a reciprocal
// pairing, even if one pair on the same port could be matched exactly.
func (v *View) checkedLink(obs networkEvidence, w topology.Window, l topology.Link) (topology.Window, string) {
	if l.State != topology.Confirmed {
		return w, "neighbor_" + string(l.State)
	}
	for _, e := range []topology.End{l.A, l.B} {
		ref := obs.end(e)
		if ref.ObservedAt.IsZero() {
			return w, "neighbor_time_incompatible"
		}
		if ref.Gap != "" {
			return w, "neighbors_incomplete"
		}
		if peer, ok := v.Graph.Peer(e.Device, e.Port); !ok || peer.Ambiguous || peer.Unobserved {
			return w, "neighbor_ambiguous"
		}
		var ok bool
		w, ok = w.Add(ref.ObservedAt, v.Manifest.ObservationSkew)
		if !ok {
			return w, "neighbor_time_incompatible"
		}
	}
	return w, ""
}

func (v *View) rootWindow(s *NetworkScope, obs networkEvidence, d *swtele.Device) topology.Window {
	var w topology.Window
	if s.Port == "" {
		return w
	}
	dim := swtele.DimInterfaces
	if a := d.Aggregate(s.Port); a != nil {
		dim = swtele.DimAggregates
	} else if i := d.Interfaces.Get(s.Port); i == nil {
		networkGap(s, "port_unavailable")
		return w
	} else if i.Kind == swtele.KindAggregate {
		networkGap(s, "aggregates_incomplete")
		return w
	}
	ref := obs.index.Ref(d, s.Port, dim)
	if ref.Gap != "" {
		networkGap(s, "port_incomplete")
		return w
	}
	return w.With(ref.ObservedAt)
}

func (v *View) hopLinks(h networkHop, port string) []topology.Link {
	if h.depth == 0 && port != "" {
		return slices.Collect(v.Graph.LinksOn(h.device, port))
	}
	return v.Graph.LinksOf(h.device)
}

// Dependencies follows reciprocal links for at most three hops. Directed
// walks never continue through equal or unknown tiers. Each cable appears
// once, including when a cycle or a second independent uplink is observed.
func (v *View) Dependencies(d *swtele.Device, port string, depth int, direction string) DependencyReport {
	return v.dependencies(v.networkEvidence(), d, port, depth, direction)
}

func (v *View) dependencies(obs networkEvidence, d *swtele.Device, port string, depth int, direction string) DependencyReport {
	r := DependencyReport{NetworkScope: v.networkScope(d, port), Items: []Dependency{}}
	if depth < 1 || depth > 3 || !slices.Contains([]string{"both", "upstream", "downstream"}, direction) {
		networkGap(&r.NetworkScope, "invalid_traversal")
		return r
	}
	w := v.rootWindow(&r.NetworkScope, obs, d)
	if len(r.Gaps) > 0 {
		return r
	}
	if v.Graph == nil || obs.end(topology.End{Device: d}).Gap != "" {
		networkGap(&r.NetworkScope, "neighbors_incomplete")
		return r
	}
	if v.restrictedTopology || v.selection != nil || v.Ledger.Len() < len(v.Manifest.Devices) {
		networkGap(&r.NetworkScope, "restricted_topology")
	}
	r.walk(v, obs, networkHop{device: v.Ledger.ViewOf(d), window: w}, depth, direction)
	slices.SortFunc(r.Items, func(a, b Dependency) int {
		return cmp.Or(cmp.Compare(a.Depth, b.Depth), cmp.Compare(a.From.Mgmt, b.From.Mgmt),
			cmp.Compare(a.From.Port, b.From.Port), cmp.Compare(a.To.Mgmt, b.To.Mgmt), cmp.Compare(a.To.Port, b.To.Port))
	})
	return r
}

func (r *DependencyReport) walk(v *View, obs networkEvidence, root networkHop, depth int, direction string) {
	type portID struct {
		host *swtele.Device
		key  string
	}
	seen := map[portID]bool{}
	queued := map[*swtele.Device]bool{root.device: true}
	queue := []networkHop{root}
	scans := 0
	for len(queue) > 0 {
		h := queue[0]
		queue = queue[1:]
		for _, l := range v.hopLinks(h, r.Port) {
			scans++
			if scans > 4*maxNetworkItems {
				networkGap(&r.NetworkScope, "traversal_limit")
				return
			}
			if seen[portID{l.A.Device, swtele.InterfaceKey(l.A.Port)}] || (r.Port != "" && l.B.Device == root.device) {
				continue
			}
			w, gap := v.checkedLink(obs, h.window, l)
			if gap != "" {
				networkGap(&r.NetworkScope, gap)
				continue
			}
			dir := linkDirection(l)
			if dir == "unknown" {
				networkGap(&r.NetworkScope, "direction_unknown")
			}
			if direction != "both" && direction != dir {
				continue
			}
			if len(r.Items) >= maxNetworkItems {
				networkGap(&r.NetworkScope, "traversal_limit")
				return
			}
			seen[portID{l.B.Device, swtele.InterfaceKey(l.B.Port)}] = true
			r.Items = append(r.Items, Dependency{obs.end(l.A), obs.end(l.B), h.depth + 1, string(l.State), dir})
			if h.depth+1 < depth && !queued[l.B.Device] {
				queue = append(queue, networkHop{l.B.Device, h.depth + 1, w})
				queued[l.B.Device] = true
			}
		}
	}
}
