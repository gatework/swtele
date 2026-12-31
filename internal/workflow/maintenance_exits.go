package workflow

import (
	"context"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// MaintenanceExits counts first hops proven to lead to the target without
// revisiting the origin. It makes no claim of end-to-end disjointness.
type MaintenanceExits struct {
	Links   int `json:"links"`
	Logical int `json:"logical"`
	Peers   int `json:"peers"`
}

func (w *withdrawal) checkExits(ctx context.Context, p *MaintenancePath, d *swtele.Device, g goal) {
	if d == g.device {
		return
	}
	a, b := p.ExitsBefore, w.exits(ctx, d, g, p, true)
	p.ExitsAfter = &b
	if a.Logical > b.Logical || a.Peers > b.Peers || a.Links > b.Links {
		p.State = "degraded"
		addCode(&p.Risks, "exits_reduced")
	}
}

func (w *withdrawal) exits(ctx context.Context, d *swtele.Device, g goal, p *MaintenancePath, after bool) MaintenanceExits {
	ports := map[string]bool{}
	peers := map[*swtele.Device]bool{}
	var result MaintenanceExits
	for _, l := range w.v.Graph.LinksOf(d) {
		if (*w.budget) <= 0 || ctx.Err() != nil {
			addCode(&p.Gaps, "traversal_limit")
			break
		}
		(*w.budget)--
		next, gap, pass := w.edge(l, g.window, p.VLAN, false, after)
		if !pass {
			addCode(&p.Gaps, gap)
			continue
		}
		target := g
		target.window = next
		onward := w.walk(ctx, l.B.Device, target, p.VLAN, after, d)
		if onward.state != "reachable" {
			for _, reason := range onward.gaps {
				addCode(&p.Gaps, reason)
			}
			continue
		}
		if !after {
			p.observedRoutes = append(p.observedRoutes, publicHops([]topology.Link{l})...)
			p.observedRoutes = append(p.observedRoutes, publicHops(onward.path)...)
		}
		name := l.A.Port
		if i := d.Interfaces.Get(l.A.Port); i != nil && i.Aggregate != "" {
			name = i.Aggregate
		}
		ports[swtele.InterfaceKey(name)] = true
		peers[l.B.Device] = true
		result.Links++
	}
	result.Logical, result.Peers = len(ports), len(peers)
	return result
}
