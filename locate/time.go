package locate

import (
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// All observations contributing to an attachment must fit in one interval.
type observationWindow = topology.Window

func sameWindow(a, b time.Time, limit time.Duration) bool {
	return !a.IsZero() && !b.IsZero() && a.Sub(b).Abs() <= limit
}

// The STP state and mapping tables can span multiple observations.
type roleSample struct{ at, through time.Time }

func (s roleSample) include(w observationWindow, skew time.Duration) (observationWindow, bool) {
	return w.With(s.through).Add(s.at, skew)
}

// portEvidence lists observations that can independently support the observed
// access role. A positive neighbor identification specifically requires LLDP/CDP.
func portEvidence(d *swtele.Device, port string, peer bool) []roleSample {
	var samples []roleSample
	if peer || d.Coverage.Complete(swtele.DimNeighbors) && topology.SilentEdge(d, port) {
		samples = append(samples, roleSample{at: d.CollectedAt(swtele.DimNeighbors)})
	}
	if peer {
		return samples
	}
	if i := d.Interfaces.Get(port); i != nil && i.Switching != nil && i.Switching.Mode == swtele.ModeAccess {
		samples = append(samples, roleSample{at: d.CollectedAt(swtele.DimInterfaces)})
	}
	// A file timestamp must not refresh a role inferred from old LLDP data.
	if d.Coverage.Complete(swtele.DimConfig) && ledger.ObservedConfig(d) {
		if c := d.Config.Port(port); c != nil && (c.Edge.Or(false) || c.Mode == swtele.ModeAccess) {
			samples = append(samples, roleSample{at: d.Config.At})
		}
	}
	for _, stp := range d.L2.STP.Ports {
		if stp.Edge.Or(false) && swtele.InterfaceKey(stp.Port) == swtele.InterfaceKey(port) {
			samples = append(samples, roleSample{at: d.CollectedAt(swtele.DimSTP), through: d.L2.STP.ObservedThrough})
			break
		}
	}
	return samples
}

func (x *Locator) attachmentEvidence(bindings []Binding, edge *swtele.Device, p *Port, peer bool) string {
	if reason := aggregateConflict(edge, p.Interface); reason != "" {
		return reason
	}
	if !edge.Coverage.Complete(swtele.DimMAC) {
		return "MAC 表不完整，无法确认唯一接入口"
	}
	if len(bindings) > 0 && !slices.ContainsFunc(bindings, func(b Binding) bool { return x.g.Connected(x.l.Device(b.Mgmt), edge) }) {
		return "缺少连接 ARP 报告设备与接入口的双向邻接证据"
	}
	skew := x.options.MaxSkew
	if skew <= 0 {
		return ""
	}
	base, ok := (observationWindow{}).Add(p.ObservedAt, skew)
	if !ok {
		return "MAC 表采样时间未知"
	}
	for _, sample := range portEvidence(edge, p.Interface, peer) {
		p.RoleObservedAt = sample.at
		w, ok := sample.include(base, skew)
		if !ok {
			continue
		}
		if len(bindings) == 0 || slices.ContainsFunc(bindings, func(b Binding) bool {
			bound, contemporaneous := w.Add(b.ObservedAt, skew)
			return contemporaneous && x.connectedDuring(x.l.Device(b.Mgmt), edge, bound)
		}) {
			return ""
		}
	}
	return "ARP 绑定、MAC 表或端口和邻接证据的采样时间未知或超出关联窗口"
}

// BindingConnected checks the same reciprocal path as the original wired
// lookup after an external observation has widened its required interval.
func (x *Locator) BindingConnected(b Binding, p Port, w topology.Window) bool {
	from, to := x.l.Device(b.Mgmt), x.l.Device(p.Mgmt)
	if from == nil || to == nil || !from.Coverage.Complete(swtele.DimARP) {
		return false
	}
	if x.options.MaxSkew <= 0 {
		return x.g.Connected(from, to)
	}
	return w.Within(x.options.MaxSkew) && x.connectedDuring(from, to, w)
}

type pathWindow struct {
	from, to *swtele.Device
	window   observationWindow
}

func (x *Locator) connectedDuring(from, to *swtele.Device, w observationWindow) bool {
	if from == to || !x.g.Connected(from, to) {
		return from == to
	}
	key := pathWindow{from, to, w}
	if result, known := x.paths[key]; known {
		return result
	}
	found := x.pathWithin(from, to, w)
	if x.paths != nil {
		x.paths[key] = found
	}
	return found
}

// Search reciprocal links under a single time bound. Different routes to the
// same switch can span different intervals. A narrower interval can follow
// every remaining link that a wider interval could follow.
func (x *Locator) pathWithin(from, to *swtele.Device, w observationWindow) bool {
	type step struct {
		d *swtele.Device
		w observationWindow
	}
	w, ok := w.Add(from.CollectedAt(swtele.DimNeighbors), x.options.MaxSkew)
	if !ok {
		return false
	}
	queue := []step{{from, w}}
	seen := map[*swtele.Device][]observationWindow{from: {w}}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, link := range x.g.LinksOf(n.d) {
			peer := link.B.Device
			if link.State != topology.Confirmed || peer == nil {
				continue
			}
			next, ok := n.w.Add(peer.CollectedAt(swtele.DimNeighbors), x.options.MaxSkew)
			if !ok || slices.ContainsFunc(seen[peer], func(old observationWindow) bool {
				return !old.First.Before(next.First) && !old.Last.After(next.Last)
			}) {
				continue
			}
			if peer == to {
				return true
			}
			seen[peer] = append(seen[peer], next)
			queue = append(queue, step{peer, next})
		}
	}
	return false
}

// ObservationSkew is the maximum interval allowed for correlating observations.
func (x *Locator) ObservationSkew() time.Duration {
	if x == nil {
		return 0
	}
	return x.options.MaxSkew
}
