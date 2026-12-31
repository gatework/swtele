package workflow

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

type reach struct {
	state string
	path  []topology.Link
	gaps  []string
}

type step struct {
	device *swtele.Device
	parent int
	link   topology.Link
	window topology.Window
}

func (w *withdrawal) removed(e topology.End) (bool, string) {
	if !w.affected(e) {
		return false, ""
	}
	if w.port == "" || swtele.InterfaceKey(e.Port) == w.port || w.port == w.group {
		return true, ""
	}
	b := w.report.Bundle
	if b == nil || b.ActiveAfter == nil {
		return false, "member_state_unknown"
	}
	if *b.ActiveAfter == 0 || slices.Contains(b.Risks, "min_links") || slices.Contains(w.report.Risks, "peer_min_links") {
		return true, ""
	}
	if w.peerGap != "" {
		return false, w.peerGap
	}
	if slices.Contains(w.report.Gaps, "peer_min_links_unknown") {
		return false, "peer_min_links_unknown"
	}
	if gap := w.report.lacpGap(); gap != "" {
		return false, gap
	}
	if slices.Contains(b.Gaps, "min_links_unknown") {
		return false, "min_links_unknown"
	}
	return false, ""
}

func (w *withdrawal) edge(l topology.Link, window topology.Window, vlan int, physical, after bool) (topology.Window, string, bool) {
	if w.peerGap == "peer_bundle_conflict" && (w.affected(l.A) || w.affected(l.B)) {
		return window, w.peerGap, false
	}
	if after {
		for _, e := range []topology.End{l.A, l.B} {
			if cut, gap := w.removed(e); cut || gap != "" {
				return window, gap, false
			}
		}
	}
	if l.B.Device == nil {
		if l.State == topology.Unmanaged && (w.v.Graph.Role(l.A.Device, l.A.Port) == topology.RoleEdge || w.apUplink(l.A.Device, l.A.Port)) {
			return window, "", false
		}
		return window, "neighbor_" + string(l.State), false
	}
	if l.A.Device.Identity.Site != l.B.Device.Identity.Site {
		return window, "scope_unverified", false
	}
	next, gap := w.v.checkedLink(w.obs, window, l)
	if gap != "" {
		return next, gap, false
	}
	next, gap = w.linkWindow(l, next, physical)
	if gap != "" {
		return next, gap, false
	}
	if physical {
		return physicalCarriage(l, next)
	}
	out, in := path.LinkCarriage(l.A, l.B, vlan), path.LinkCarriage(l.B, l.A, vlan)
	if out == "blocked" || in == "blocked" {
		return next, "", false
	}
	if out != "allowed" || in != "allowed" {
		return next, "carriage_unverified", false
	}
	return next, "", true
}

func physicalCarriage(l topology.Link, next topology.Window) (topology.Window, string, bool) {
	// The fallback is physical adjacency only. Even this weaker
	// witness needs two operational ends, not just a cached LLDP row.
	for _, end := range []topology.End{l.A, l.B} {
		i := end.Device.Interfaces.Get(end.Port)
		if i == nil || i.Oper == swtele.StateUnknown {
			return next, "port_incomplete", false
		}
		if i.ForwardingDown() {
			return next, "", false
		}
	}
	return next, "", true
}

func (w *withdrawal) walk(ctx context.Context, origin *swtele.Device, g goal, vlan int, after bool, avoid *swtele.Device) reach {
	if g.device == nil {
		return reach{state: "unknown", gaps: []string{g.gap}}
	}
	if after && w.port == "" && (w.root == origin || w.root == g.device) {
		return reach{state: "removed"}
	}
	ref := w.ref(origin, swtele.DimInterfaces)
	if ref.Gap != "" {
		return reach{state: "unknown", gaps: []string{ref.Gap}}
	}
	window, ok := g.window.Add(ref.ObservedAt, w.v.Manifest.ObservationSkew)
	if !ok {
		return reach{state: "unknown", gaps: []string{"observation_skew"}}
	}
	queue := []step{{device: origin, parent: -1, window: window}}
	seen := map[*swtele.Device]bool{origin: true}
	var gaps []string
	for n := 0; n < len(queue); n++ {
		cur := queue[n]
		if cur.device == g.device {
			var links []topology.Link
			for j := n; j > 0; j = queue[j].parent {
				links = append(links, queue[j].link)
			}
			slices.Reverse(links)
			return reach{state: "reachable", path: links}
		}
		if ctx.Err() != nil || (*w.budget) <= 0 {
			return reach{state: "unknown", gaps: []string{"traversal_limit"}}
		}
		addCode(&gaps, w.ref(cur.device, swtele.DimNeighbors).Gap)
		for _, l := range w.v.Graph.LinksOf(cur.device) {
			(*w.budget)--
			if (*w.budget) < 0 {
				return reach{state: "unknown", gaps: []string{"traversal_limit"}}
			}
			peer := l.B.Device
			if seen[peer] || peer != nil && peer == avoid {
				continue
			}
			next, reason, pass := w.edge(l, cur.window, vlan, g.kind == "core_topology", after)
			if !pass {
				addCode(&gaps, reason)
				continue
			}
			seen[peer] = true
			queue = append(queue, step{device: peer, parent: n, link: l, window: next})
		}
	}
	if len(gaps) > 0 {
		return reach{state: "unknown", gaps: gaps}
	}
	return reach{state: "blocked"}
}

func publicHops(links []topology.Link) []MaintenanceHop {
	var hops []MaintenanceHop
	for _, l := range links {
		hops = append(hops, MaintenanceHop{From: swtele.ObservationKey(l.A.Device.Identity), Port: PublicPort(l.A.Port), To: swtele.ObservationKey(l.B.Device.Identity), PeerPort: PublicPort(l.B.Port)})
	}
	return hops
}

func (w *withdrawal) checkPath(ctx context.Context, d *swtele.Device, g goal, vlan int) MaintenancePath {
	p := MaintenancePath{Origin: swtele.ObservationKey(d.Identity), VLAN: vlan, Goal: g.kind}
	if g.device != nil {
		p.Destination = swtele.ObservationKey(g.device.Identity)
	}
	addCode(&p.Gaps, g.gap)
	a, b := w.walk(ctx, d, g, vlan, false, nil), w.walk(ctx, d, g, vlan, true, nil)
	p.Before, p.After = a.state, b.state
	p.BeforePath, p.AfterPath = publicHops(a.path), publicHops(b.path)
	for _, gap := range a.gaps {
		addCode(&p.Gaps, gap)
	}
	if g.kind == "gateway" && a.state == "reachable" && d != g.device {
		exits := w.exits(ctx, d, g, &p, false)
		p.ExitsBefore = &exits
		p.ObservedSharedTransit = w.sharedOnWitness(ctx, &p, d, g, a)
	}
	p.observationGap = len(p.Gaps) > 0
	for _, gap := range b.gaps {
		addCode(&p.Gaps, gap)
	}
	switch {
	case g.kind != "gateway":
		p.State = "unknown"
		if a.state == "reachable" && (b.state == "removed" || b.state == "blocked") {
			addCode(&p.Risks, "core_path_lost")
		}
	case a.state == "blocked":
		p.State = "preexisting"
	case a.state == "unknown" || b.state == "unknown":
		p.State = "unknown"
	case w.localEdge && slices.Contains(w.report.Risks, "local_attachment_removed"):
		p.State, p.After, p.AfterPath = "lost", "removed", nil
	case b.state != "reachable":
		p.State = "lost"
	default:
		p.State = "retained"
		if slices.ContainsFunc(a.path, func(l topology.Link) bool {
			left, _ := w.removed(l.A)
			right, _ := w.removed(l.B)
			return left || right
		}) {
			p.State = "degraded"
			addCode(&p.Risks, "path_changed")
		}
		w.checkSurvivors(ctx, &p, d, g, b)
		w.checkExits(ctx, &p, d, g)
	}
	return p
}

// Record a mandatory transit before withdrawal independently of the
// hypothetical path. An unknown alternative cannot prove a single point.
func (w *withdrawal) sharedOnWitness(ctx context.Context, p *MaintenancePath, d *swtele.Device, g goal, a reach) string {
	for _, l := range a.path {
		if l.B.Device == g.device {
			break
		}
		alt := w.walk(ctx, d, g, p.VLAN, false, l.B.Device)
		switch alt.state {
		case "blocked":
			return swtele.ObservationKey(l.B.Device.Identity)
		case "unknown":
			addCode(&p.Gaps, "independence_unverified")
		}
	}
	return ""
}

// Test each intermediate device on the surviving witness. Parallel cables
// through the same switch cannot conceal a common failure point.
func (w *withdrawal) checkSurvivors(ctx context.Context, p *MaintenancePath, d *swtele.Device, g goal, b reach) {
	for _, l := range b.path {
		if l.B.Device == g.device {
			break
		}
		alt := w.walk(ctx, d, g, p.VLAN, true, l.B.Device)
		if alt.state == "unknown" {
			addCode(&p.Gaps, "independence_unverified")
			continue
		}
		if alt.state == "blocked" {
			addCode(&p.Risks, "shared_transit")
			p.SharedTransit = swtele.ObservationKey(l.B.Device.Identity)
			if w.walk(ctx, d, g, p.VLAN, false, l.B.Device).state == "reachable" {
				p.State = "degraded"
			}
			break
		}
	}
}

func (w *withdrawal) linkWindow(l topology.Link, next topology.Window, physical bool) (topology.Window, string) {
	for _, e := range []topology.End{l.A, l.B} {
		if reason := w.ref(e.Device, swtele.DimNeighbors).Gap; reason != "" {
			return next, reason
		}
		dims := []evidence.Dimension{swtele.DimInterfaces}
		if !physical {
			if at := e.Device.L2.STP.ObservedThrough; !at.IsZero() {
				if at.After(w.opts.Now) {
					return next, "invalid_evidence_time"
				}
				next = next.With(at)
			}
			dims = append(dims, swtele.DimSTP)
		}
		if i := e.Device.Interfaces.Get(e.Port); i != nil && (i.Aggregate != "" || i.Kind == swtele.KindAggregate) {
			dims = append(dims, swtele.DimAggregates)
		}
		for _, dim := range dims {
			ref := w.ref(e.Device, dim)
			if ref.Gap != "" {
				return next, ref.Gap
			}
			var ok bool
			next, ok = next.Add(ref.ObservedAt, w.v.Manifest.ObservationSkew)
			if !ok {
				return next, "observation_skew"
			}
		}
	}
	return next, ""
}
