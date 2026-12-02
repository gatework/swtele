package locate

import (
	"slices"
	"time"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// Downstream follows a fabric leaf's local forwarding entry through confirmed
// physical neighbors. A remote or missing entry cannot prove an attachment.
func (x *Locator) Downstream(start *swtele.Device, port string, mac swtele.MAC, vlan int, at time.Time, skew time.Duration) Location {
	result := Location{MAC: mac, Confidence: Unknown}
	if start == nil || mac.IsZero() || vlan == 0 {
		return result
	}
	walk := forwardWalk{locator: x, mac: mac, vlan: vlan, at: at, skew: skew, visited: map[*swtele.Device]bool{}}
	walk.follow(&result, start, port, 0)
	classify(&result)
	return result
}

type forwardWalk struct {
	locator *Locator
	mac     swtele.MAC
	vlan    int
	at      time.Time
	skew    time.Duration
	visited map[*swtele.Device]bool
}

func (w *forwardWalk) follow(result *Location, d *swtele.Device, port string, depth int) {
	ref := ledger.MACRef{Device: d, Entry: swtele.MACEntry{Port: port, MAC: w.mac, VLAN: w.vlan}}
	p, peer, known := w.locator.port(ref)
	if w.visited[d] || depth >= 32 {
		p.Reason = "经过设备重复或已达跳数上限"
		result.Candidates = append(result.Candidates, p)
		return
	}
	w.visited[d] = true
	defer delete(w.visited, d)
	if !w.aligned(d, swtele.DimNeighbors) || peer.Unobserved {
		p.Reason = "相邻设备身份或邻接观测时间无法核实"
		result.Candidates = append(result.Candidates, p)
		return
	}
	if peer.Device == nil {
		current := w.aligned(d, swtele.DimMAC) && d.Coverage.Complete(swtele.DimMAC) && slices.ContainsFunc(w.locator.l.MACs(w.mac), func(f ledger.MACRef) bool {
			return f.Device == d && f.Entry.VLAN == w.vlan && f.Entry.OnPort() && swtele.InterfaceKey(f.Entry.Port) == swtele.InterfaceKey(port)
		})
		if !current {
			p.Reason = "已知 Leaf 转发口，缺少同一时段接入口的完整 MAC 表证据"
			result.Candidates = append(result.Candidates, p)
			return
		}
		if p.Role == string(topology.RoleEdge) || known && p.Role == string(topology.RoleInfra) {
			result.Access = append(result.Access, p)
			return
		}
		p.Reason = "缺少接入或下游邻接证据"
		result.Candidates = append(result.Candidates, p)
		return
	}
	result.Path = append(result.Path, p)
	next := peer.Device
	if !next.Coverage.Complete(swtele.DimMAC) || !w.aligned(next, swtele.DimMAC) || !w.aligned(next, swtele.DimNeighbors) {
		p.Reason = "下游转发表覆盖或时间不满足关联要求"
		result.Candidates = append(result.Candidates, p)
		return
	}
	confirmed := slices.ContainsFunc(w.locator.g.LinksOf(d), func(link topology.Link) bool {
		if link.State != topology.Confirmed || link.B.Device != next {
			return false
		}
		if swtele.InterfaceKey(link.A.Port) == swtele.InterfaceKey(port) {
			return true
		}
		i := d.Interfaces.Get(link.A.Port)
		return i != nil && i.Aggregate != "" && swtele.InterfaceKey(i.Aggregate) == swtele.InterfaceKey(port)
	})
	if !confirmed {
		p.Reason = "到下游的物理邻接未经双向确认"
		result.Candidates = append(result.Candidates, p)
		return
	}
	ports := map[string]bool{}
	for _, f := range w.locator.l.MACs(w.mac) {
		if f.Device != next || f.Entry.VLAN != w.vlan || !f.Entry.OnPort() {
			continue
		}
		k := swtele.InterfaceKey(f.Entry.Port)
		if ports[k] {
			continue
		}
		ports[k] = true
		w.follow(result, next, f.Entry.Port, depth+1)
	}
	if len(ports) == 0 {
		p.Reason = "下游未学到该 MAC"
		result.Candidates = append(result.Candidates, p)
	}
}

func (w *forwardWalk) aligned(d *swtele.Device, dim evidence.Dimension) bool {
	sampled := d.CollectedAt(dim)
	return !sampled.IsZero() && !w.at.IsZero() && (w.skew <= 0 || sampled.Sub(w.at).Abs() <= w.skew)
}
