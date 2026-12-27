// Package path traces the layer-2 forwarding path between two endpoints
// over the confirmed links of the topology.
//
// Both ends are first located on their access ports. Within one VLAN the
// path is the shortest walk over confirmed links whose two ends carry the
// VLAN. Across VLANs the path runs to the source's gateway, marks a
// layer-3 hop, and continues from the destination's gateway; routes
// between gateways use time-correlated runtime forwarding tables when available.
package path

import (
	"slices"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

// Hop is one device on the path.
type Hop struct {
	Device *swtele.Device `json:"-"`
	Name   string         `json:"device"`
	// In and Out identify ingress and egress, including a known terminal's
	// switch port at the start or end of the segment.
	In   string `json:"in,omitempty"`
	Out  string `json:"out,omitempty"`
	VLAN int    `json:"vlan,omitempty"`
	// InVLAN is set when a gateway changes from this ingress VLAN to VLAN.
	InVLAN int `json:"in_vlan,omitempty"`
	// Routed marks a layer-3 gateway, including the boundary of an
	// access branch whose onward route is unresolved.
	Routed bool `json:"routed,omitempty"`
	// Unchecked describes the link arriving from the previous hop when
	// port state, VLAN carriage or STP forwarding is unverified.
	// The first hop of a segment has no such link.
	Unchecked bool `json:"unchecked,omitempty"`
}

// Status is the outcome of a trace.
type Status string

const (
	// Found means a full path joins the source and destination.
	Found Status = "found"
	// Partial means access evidence exists at both ends but no single end-to-end path is established.
	Partial Status = "partial"
	// Unlocated means an end could not be located on an access port.
	Unlocated Status = "unlocated"
)

// Result is a traced path.
type Result struct {
	From   locate.Location `json:"from"`
	To     locate.Location `json:"to"`
	Status Status          `json:"status"`
	Hops   []Hop           `json:"hops,omitempty"`
	// Branches retain independent access segments when an end-to-end path is missing.
	FromBranches     []Branch      `json:"from_branches,omitempty"`
	ToBranches       []Branch      `json:"to_branches,omitempty"`
	Routes           []RouteBranch `json:"routes,omitempty"`
	GatewayUnchecked bool          `json:"gateway_unchecked,omitempty"`
	RoutesTruncated  bool          `json:"routes_truncated,omitempty"`
	// Reason explains a Partial or Unlocated result.
	Reason string `json:"reason,omitempty"`
}

// ResultStatus reports whether all forwarding branches are established.
func (r Result) ResultStatus() string {
	if r.Status != Found || r.GatewayUnchecked || r.RoutesTruncated || slices.ContainsFunc(r.Hops, func(h Hop) bool { return h.Unchecked }) || slices.ContainsFunc(r.Routes, func(b RouteBranch) bool { return !b.Delivered }) {
		return "partial"
	}
	return "ok"
}

// Tracer traces paths in one ledger.
type Tracer struct {
	l *ledger.Ledger
	g *topology.Graph
	x *locate.Locator
}

// New returns a tracer.
func New(l *ledger.Ledger, g *topology.Graph, x *locate.Locator) *Tracer {
	return &Tracer{l: l, g: g, x: x}
}

// Trace locates both addresses and traces the path between them.
func (t *Tracer) Trace(src, dst string) Result {
	return t.TraceLocations(t.x.Locate(src), t.x.Locate(dst))
}

// step is a device reached by the search: in is its port the link
// arrives on, via the parent's port it leaves by.
type step struct {
	dev       *swtele.Device
	in, via   string
	prev      int
	unchecked bool
}

// walk runs a breadth-first search from (from, fromPort) to to over
// confirmed links carrying vlan. It returns the hops and whether to was
// reached; when not, the hops are just the first device.
func (t *Tracer) walk(from *swtele.Device, fromPort string, to *swtele.Device, toPort string, vlan int) ([]Hop, bool) {
	if hops, ok := t.walkLinks(from, fromPort, to, toPort, vlan, false); ok {
		return hops, true
	}
	return t.walkLinks(from, fromPort, to, toPort, vlan, true)
}

func (t *Tracer) walkLinks(from *swtele.Device, fromPort string, to *swtele.Device, toPort string, vlan int, allowUnchecked bool) ([]Hop, bool) {
	steps := []step{{dev: from, prev: -1}}
	seen := map[*swtele.Device]bool{from: true}
	found := -1
	for n := 0; n < len(steps) && found < 0; n++ {
		s := steps[n]
		if s.dev == to {
			found = n
			break
		}
		for _, l := range t.g.LinksOf(s.dev) {
			nb := l.B.Device
			if l.State != topology.Confirmed || nb == nil || seen[nb] {
				continue
			}
			carriage := linkCarriage(l.A, l.B, vlan)
			if carriage == "blocked" || carriage == "unknown" && !allowUnchecked {
				continue
			}
			seen[nb] = true
			steps = append(steps, step{dev: nb, in: l.B.Port, via: l.A.Port, prev: n, unchecked: carriage == "unknown"})
		}
	}
	if found < 0 {
		return []Hop{{Device: from, Name: from.Name(), In: fromPort, VLAN: vlan}}, false
	}
	var rev []step
	for n := found; n >= 0; n = steps[n].prev {
		rev = append(rev, steps[n])
	}
	hops := make([]Hop, 0, len(rev))
	for n, s := range slices.Backward(rev) {
		h := Hop{Device: s.dev, Name: s.dev.Name(), In: s.in, VLAN: vlan, Unchecked: s.unchecked}
		if n > 0 {
			h.Out = rev[n-1].via
		}
		hops = append(hops, h)
	}
	hops[0].In, hops[len(hops)-1].Out = fromPort, toPort
	return hops, true
}

// carries reports whether port of d forwards vlan, and whether that is
// known. An aggregate member answers for its aggregate.
func carries(d *swtele.Device, port string, vlan int) (ok, known bool) {
	i := d.Interfaces.Get(port)
	if i == nil {
		return true, false
	}
	if i.Admin == swtele.StateDown || i.Oper != swtele.StateUnknown && !i.Up() {
		return false, true
	}
	up := i.Up()
	if i.Aggregate != "" {
		_, selected, observed := memberStatus(d, i)
		if observed && !selected {
			return false, true
		}
		up = up && observed
		agg := d.Interfaces.Get(i.Aggregate)
		if agg == nil {
			return true, false
		}
		if agg.Admin == swtele.StateDown || agg.Oper != swtele.StateUnknown && !agg.Up() {
			return false, true
		}
		up = up && agg.Up()
		if agg.Switching != nil {
			i = agg
		}
	}
	sw := i.Switching
	if sw == nil || vlan == 0 {
		return true, false
	}
	switch sw.Mode {
	case swtele.ModeRouted:
		return false, true
	case swtele.ModeAccess:
		p, known := sw.PVID.Get()
		return !known || p == vlan, known && up
	case swtele.ModeUnknown, swtele.ModeTrunk, swtele.ModeHybrid:
	}
	if sw.Allowed == nil {
		return true, false
	}
	return sw.Allowed.Contains(vlan) || sw.PVID.Or(-1) == vlan, up
}
