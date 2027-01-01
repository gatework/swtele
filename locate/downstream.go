package locate

import (
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// Downstream follows a fabric leaf's local forwarding entry through confirmed
// physical neighbors. A remote or missing entry cannot prove an attachment.
func (x *Locator) Downstream(start *swtele.Device, port string, mac swtele.MAC, vlan int, at time.Time, skew time.Duration) Location {
	return x.DownstreamInWindow(start, port, mac, vlan, topology.Window{First: at, Last: at}, skew)
}

// DownstreamInWindow carries the complete upstream proof into each independent
// wired path. A stale intermediate hop must not restart the time interval.
func (x *Locator) DownstreamInWindow(start *swtele.Device, port string, mac swtele.MAC, vlan int, window topology.Window, skew time.Duration) Location {
	result := Location{MAC: mac, Confidence: Unknown}
	if start == nil || mac.IsZero() || vlan == 0 {
		return result
	}
	walk := forwardWalk{locator: x, mac: mac, vlan: vlan, skew: skew, visited: map[*swtele.Device]bool{}}
	walk.follow(&result, x.l.ViewOf(start), port, window)
	classify(&result)
	return result
}

type forwardWalk struct {
	locator *Locator
	mac     swtele.MAC
	vlan    int
	skew    time.Duration
	visited map[*swtele.Device]bool
}

func (w *forwardWalk) follow(result *Location, d *swtele.Device, port string, window observationWindow) {
	ref := ledger.MACRef{Device: d, Entry: swtele.MACEntry{Port: port, MAC: w.mac, VLAN: w.vlan}}
	p, peer, known := w.locator.port(ref)
	if p.Reason = aggregateConflict(d, p.Interface); p.Reason != "" {
		result.Candidates = append(result.Candidates, p)
		return
	}
	if w.visited[d] || len(w.visited) >= 32 {
		p.Reason = "经过设备重复或已达跳数上限"
		result.Candidates = append(result.Candidates, p)
		return
	}
	w.visited[d] = true
	defer delete(w.visited, d)
	hasStart := !window.First.IsZero()
	window, aligned := window.Add(d.CollectedAt(swtele.DimNeighbors), w.skew)
	if !hasStart || !aligned || peer.Unobserved {
		p.Reason = "相邻设备身份或邻接观测时间无法核实"
		result.Candidates = append(result.Candidates, p)
		return
	}
	if peer.Device == nil && !peer.Ambiguous {
		w.terminal(result, d, p, known, window)
		return
	}
	result.Path = append(result.Path, p)
	w.followPeers(result, d, p, window)
}

func (w *forwardWalk) terminal(result *Location, d *swtele.Device, p Port, known bool, window observationWindow) {
	window, aligned := window.Add(d.CollectedAt(swtele.DimMAC), w.skew)
	current := aligned && d.Coverage.Complete(swtele.DimMAC) && slices.ContainsFunc(w.locator.l.MACs(w.mac), func(f ledger.MACRef) bool {
		return f.Device == d && f.Entry.VLAN == w.vlan && f.Entry.OnPort() && swtele.InterfaceKey(f.Entry.Port) == swtele.InterfaceKey(p.Interface)
	})
	if !current {
		p.Reason = "已知 Leaf 转发口，缺少同一时段接入口的完整 MAC 表证据"
		result.Candidates = append(result.Candidates, p)
		return
	}
	if p.Role == string(topology.RoleEdge) || known && p.Role == string(topology.RoleInfra) {
		for _, sample := range portEvidence(d, p.Interface, known) {
			if _, ok := sample.include(window, w.skew); ok {
				p.RoleObservedAt = sample.at
				if !slices.ContainsFunc(result.Access, func(existing Port) bool {
					return existing.Mgmt == p.Mgmt && swtele.InterfaceKey(existing.Interface) == swtele.InterfaceKey(p.Interface)
				}) {
					result.Access = append(result.Access, p)
				}
				return
			}
		}
	}
	p.Reason = "缺少接入或下游邻接证据"
	result.Candidates = append(result.Candidates, p)
}

func (w *forwardWalk) followPeers(result *Location, d *swtele.Device, p Port, window observationWindow) {
	// An aggregate can lead to several switches. Follow each confirmed peer
	// independently so one branch's sample times cannot affect another.
	peers := map[*swtele.Device]bool{}
	var order []*swtele.Device
	uncertain := false
	for link := range w.locator.g.LinksOn(d, p.Interface) {
		if link.B.Unobserved {
			uncertain = true
			continue
		}
		if link.B.Device != nil {
			if _, seen := peers[link.B.Device]; !seen {
				order = append(order, link.B.Device)
			}
			peers[link.B.Device] = peers[link.B.Device] || link.State == topology.Confirmed
		}
	}
	// Use link order for deterministic branch and candidate ordering.
	for _, next := range order {
		if !peers[next] {
			uncertain = true
			continue
		}
		nextWindow, ok := window.Add(next.CollectedAt(swtele.DimMAC), w.skew)
		if !ok || !next.Coverage.Complete(swtele.DimMAC) {
			p.Reason = "下游转发表覆盖或时间不满足关联要求"
			result.Candidates = append(result.Candidates, p)
			continue
		}
		ports := map[string]bool{}
		for _, f := range w.locator.l.MACs(w.mac) {
			if f.Device != next || f.Entry.VLAN != w.vlan || !f.Entry.OnPort() {
				continue
			}
			k := swtele.InterfaceKey(f.Entry.Port)
			if !ports[k] {
				ports[k] = true
				w.follow(result, next, f.Entry.Port, nextWindow)
			}
		}
		if len(ports) == 0 {
			p.Reason = "下游未学到该 MAC"
			result.Candidates = append(result.Candidates, p)
		}
	}
	if uncertain {
		p.Reason = "到下游的物理邻接未经双向确认"
		result.Candidates = append(result.Candidates, p)
	}
}
