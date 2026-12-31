package path

import (
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

type sampleWindow = topology.Window

func accessWindow(win sampleWindow, end locate.Location, gw locate.Gateway) sampleWindow {
	for _, b := range end.Bindings {
		if b.Mgmt == gw.Mgmt && routingVRF(b.VRF) == routingVRF(gw.VRF) {
			win = win.With(b.ObservedAt)
		}
	}
	for _, p := range end.Access {
		if len(end.Access) == 1 || p.Mgmt == gw.Mgmt {
			win = win.With(p.ObservedAt).With(p.RoleObservedAt)
		}
	}
	return win
}

func includeLinks(w *sampleWindow, hops []Hop) bool {
	for _, h := range hops {
		if len(hops) == 1 && h.VLAN == 0 {
			continue // A local router address has no L2 terminal.
		}
		*w = w.With(h.Device.L2.STP.ObservedThrough)
		dims := []evidence.Dimension{swtele.DimInterfaces, swtele.DimSTP}
		if len(hops) > 1 {
			dims = append(dims, swtele.DimNeighbors)
		}
		for _, port := range []string{h.In, h.Out} {
			i := h.Device.Interfaces.Get(port)
			if i != nil && (i.Aggregate != "" || i.Kind == swtele.KindAggregate) || h.Device.Aggregate(port) != nil {
				dims = append(dims, swtele.DimAggregates)
				break
			}
		}
		for _, dim := range dims {
			at := h.Device.CollectedAt(dim)
			if at.IsZero() || !h.Device.Coverage.Complete(dim) {
				return false
			}
			*w = w.With(at)
		}
	}
	return true
}

// Individual attachments can be valid in disjoint intervals. A path also
// needs its endpoints and the actual links and routes to coexist.
func (t *Tracer) pathContemporaneous(r *Result) bool {
	var win sampleWindow
	for _, end := range []locate.Location{r.From, r.To} {
		var ok bool
		win, ok = t.endpointWindow(win, end)
		if !ok {
			return false
		}
	}
	if !includeLinks(&win, r.Hops) {
		return false
	}
	for _, branches := range [][]Branch{r.FromBranches, r.ToBranches} {
		for _, b := range branches {
			if !includeLinks(&win, b.Hops) {
				return false
			}
		}
	}
	for _, route := range r.Routes {
		for _, step := range route.Steps {
			if step.ObservedAt.IsZero() {
				return false
			}
			win = win.With(step.ObservedAt)
		}
	}
	return win.Within(t.x.ObservationSkew())
}

func (t *Tracer) endpointWindow(win sampleWindow, end locate.Location) (sampleWindow, bool) {
	if end.Confidence == locate.Device && len(end.Owners) == 1 {
		d := t.l.Device(end.Owners[0].Mgmt)
		// ARP can associate an IP with a MAC query. Use the original
		// query to identify the source of the ownership observation.
		dim := swtele.DimAddresses
		if _, err := swtele.ParseMAC(end.Query); err == nil {
			dim = swtele.DimInterfaces
		}
		skew := t.x.ObservationSkew()
		win, ok := win.Add(d.CollectedAt(dim), skew)
		if !ok || len(end.Access) == 0 {
			return win, ok
		}
		// A device attachment is outside the walked hops, including
		// when both devices attach to the same switch.
		win, ok = win.Add(d.CollectedAt(swtele.DimNeighbors), skew)
		if !ok {
			return win, false
		}
		peer := t.l.Device(end.Access[0].Mgmt)
		return win.Add(peer.CollectedAt(swtele.DimNeighbors), skew)
	}
	for _, p := range end.Access {
		if p.ObservedAt.IsZero() || p.RoleObservedAt.IsZero() {
			return win, false
		}
		win = win.With(p.ObservedAt).With(p.RoleObservedAt)
	}
	for _, b := range end.Bindings {
		win = win.With(b.ObservedAt)
	}
	return win, true
}
