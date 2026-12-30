package priority

import (
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// Options supplies identity and receipt constraints for published views.
// Unpublished in-memory graphs without receipts use device coverage.
type Options struct {
	Ledger, Prior     *ledger.Ledger
	Current, Previous *ledger.Round
	MaxSkew           time.Duration
	// Restricted marks a subgraph that cannot establish the absence of other paths.
	Restricted bool
}

// Engine borrows the read-only views of one comparison. Its indexes are
// immutable after construction and are never shared between batches.
type Engine struct {
	policy  policyIndex
	opts    Options
	graph   *topology.Graph
	links   map[endpoint]adjacency
	uplinks map[netip.Addr]upstream
	bundles map[*swtele.Device]bundleIndex
}

type upstream struct {
	total, down int
	// Each round must be internally consistent. Adjacent rounds may be
	// farther apart than the allowed skew between simultaneous samples.
	current, previous topology.Window
}

type endpoint struct {
	host netip.Addr
	port string
}

type adjacency struct {
	local, remote *swtele.Device
	peerPort      string
	historical    bool
	at            time.Time
}

// New indexes reciprocal links once, before evaluating individual findings.
func New(policy Policy, current, previous *topology.Graph, options ...Options) *Engine {
	e := &Engine{policy: indexPolicy(policy), graph: current, links: make(map[endpoint]adjacency),
		uplinks: make(map[netip.Addr]upstream), bundles: make(map[*swtele.Device]bundleIndex)}
	if len(options) != 0 {
		e.opts = options[0]
	}
	if e.opts.Ledger != nil {
		for _, d := range e.opts.Ledger.Devices() {
			if len(d.Aggregates) > 0 {
				e.bundles[d] = e.indexBundles(d)
			}
		}
	}
	e.indexLinks(current, false)
	e.indexLinks(previous, true)
	return e
}

func complete(round *ledger.Round, d *swtele.Device, dims ...evidence.Dimension) bool {
	if d == nil || !d.Coverage.Complete(dims...) {
		return false
	}
	if round != nil {
		for _, dim := range dims {
			if !round.Status(d, dim).Complete() {
				return false
			}
		}
	}
	return true
}

// Unknown roles can never prove the direction of a link.
func tier(d *swtele.Device) int { return topology.Tier(d) }

// CompareTier compares known inventory layers.
func CompareTier(a, b *swtele.Device) int { return topology.CompareTier(a, b) }

func isUplink(a, b *swtele.Device) bool {
	local, remote := tier(a), tier(b)
	return local > 0 && (remote > local || local == 3 && remote == 3)
}

func endID(end topology.End) endpoint {
	if end.Device == nil {
		return endpoint{}
	}
	return endpoint{end.Device.Identity.Mgmt, swtele.InterfaceKey(end.Port)}
}

// A stale, shared or one-way advertisement is never enough to identify a
// physical fault domain. A contradictory current advertisement also blocks
// inheritance of the former cable, at either end.
func (e *Engine) indexLinks(g *topology.Graph, historical bool) {
	if g == nil {
		return
	}
	claims := make(map[endpoint]int, 2*len(g.Links))
	for _, l := range g.Links {
		claims[endID(l.A)]++
		claims[endID(l.B)]++
	}
	for _, link := range g.Links {
		a, b := endID(link.A), endID(link.B)
		if historical {
			_, hasA := e.links[a]
			_, hasB := e.links[b]
			if hasA || hasB {
				continue
			}
		}
		distinct := a.port != "" && b.port != "" && claims[a] == 1 && claims[b] == 1
		e.recordEnd(link, historical, distinct)
		e.recordEnd(link.Reversed(), historical, distinct)
	}
}

func (e *Engine) recordEnd(l topology.Link, historical, eligible bool) {
	if l.A.Device == nil {
		return
	}
	from, to := endID(l.A), endID(l.B)
	a, b := l.A.Device, l.B.Device
	round := e.opts.Current
	if historical {
		round = e.opts.Previous
		if e.opts.Ledger == nil {
			return
		}
		a = e.opts.Ledger.ByMgmt(from.host)
		if !a.SameObservation(l.A.Device.Identity) {
			return
		}
		if peer := e.opts.Ledger.ByMgmt(to.host); b != nil && peer.SameObservation(b.Identity) {
			b = peer
		} else {
			// A missing or replaced peer cannot prove an outage. Its former
			// uplink must still count against a claim of total loss.
			eligible = false
		}
	}
	// Even a competing or one-way upstream prevents a sole-uplink claim.
	if isUplink(a, b) || b != nil && tier(b) == 0 || l.State == topology.Unobserved ||
		b == nil && e.graph != nil && e.graph.Role(a, l.A.Port) == topology.RoleInfra {
		u := e.uplinks[from.host]
		u.total++
		e.uplinks[from.host] = u
	}
	e.links[from] = adjacency{}
	if !eligible || l.State != topology.Confirmed || !complete(round, l.A.Device, swtele.DimNeighbors) ||
		!complete(round, l.B.Device, swtele.DimNeighbors) {
		return
	}
	at, other := l.A.Device.CollectedAt(swtele.DimNeighbors), l.B.Device.CollectedAt(swtele.DimNeighbors)
	if !observedPair(topology.Window{}, e.opts.MaxSkew, at, other) {
		return
	}
	if historical {
		// The previous role is useful only when the wiring could have
		// disappeared with the outage, never for a reused or renamed port.
		i := a.Interfaces.Get(from.port)
		observed := a.CollectedAt(swtele.DimInterfaces)
		if !down(i) || !observed.After(at) || !observed.After(other) ||
			changedPurpose(l.A.Device, i) || changedPurpose(l.B.Device, b.Interfaces.Get(to.port)) {
			return
		}
	}
	link := adjacency{a, b, to.port, historical, at}
	e.links[from] = link
	e.countDownUplink(from, link, other)
}

// A failed aggregate member alone cannot establish an upstream outage.
func (e *Engine) countDownUplink(from endpoint, link adjacency, other time.Time) {
	d := link.local
	if !isUplink(d, link.remote) || !complete(e.opts.Current, d, swtele.DimInterfaces) {
		return
	}
	port := d.Interfaces.Get(from.port)
	bundles := e.bundleMap(d)
	if !down(port) || port.Kind != swtele.KindPhysical || port.Aggregate != "" || bundles[from.port] != nil ||
		len(d.Aggregates) != 0 && bundles == nil {
		return
	}
	u := e.uplinks[from.host]
	u.down++
	if link.historical {
		u.previous = u.previous.With(link.at).With(other)
	} else {
		u.current = u.current.With(link.at).With(other)
	}
	e.uplinks[from.host] = u
}

// A former trunk now serving an access jack cannot inherit its old peer.
func changedPurpose(before *swtele.Device, i *swtele.Interface) bool {
	if i == nil || i.Switching == nil || i.Switching.Mode != swtele.ModeAccess {
		return false
	}
	old := before.Interfaces.Get(i.Name)
	return old == nil || old.Switching == nil || old.Switching.Mode != swtele.ModeAccess
}

func observedPair(window topology.Window, limit time.Duration, a, b time.Time) bool {
	return !a.IsZero() && !b.IsZero() && window.With(a).With(b).Within(limit)
}

// A shared group is allowed only for the two directly measured ends of
// this same down cable, never for every concurrent symptom on a device.
func (e *Engine) cableGroup(link adjacency, key string) string {
	a, b := link.local, link.remote
	if a == nil || !complete(e.opts.Current, b, swtele.DimInterfaces) || !down(b.Interfaces.Get(link.peerPort)) {
		return ""
	}
	reverse := e.links[endpoint{b.Identity.Mgmt, link.peerPort}]
	if reverse.remote != a || reverse.peerPort != key {
		return ""
	}
	var samples topology.Window
	if !link.historical {
		samples = samples.With(link.at).With(reverse.at)
	}
	if !observedPair(samples, e.opts.MaxSkew, a.CollectedAt(swtele.DimInterfaces), b.CollectedAt(swtele.DimInterfaces)) {
		return ""
	}
	first, second := swtele.ObservationKey(a.Identity), swtele.ObservationKey(b.Identity)
	other := link.peerPort
	if first > second {
		first, second, key, other = second, first, other, key
	}
	return string(evidence.NewHasher("swtele/priority/cable/v1").String("a", first).String("left", key).String("b", second).String("right", other).Sum())
}
