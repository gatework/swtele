package path

import (
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
)

type sampleWindow struct{ first, last time.Time }

func (w sampleWindow) add(at time.Time) sampleWindow {
	if at.IsZero() {
		return w
	}
	if w.first.IsZero() || at.Before(w.first) {
		w.first = at
	}
	if w.last.IsZero() || at.After(w.last) {
		w.last = at
	}
	return w
}

func accessWindow(win sampleWindow, end locate.Location, gw locate.Gateway) sampleWindow {
	for _, b := range end.Bindings {
		if b.Mgmt == gw.Mgmt && routingVRF(b.VRF) == routingVRF(gw.VRF) {
			win = win.add(b.ObservedAt)
		}
	}
	for _, p := range end.Access {
		if len(end.Access) == 1 || p.Mgmt == gw.Mgmt {
			win = win.add(p.ObservedAt).add(p.RoleObservedAt)
		}
	}
	return win
}

func includeLinks(w *sampleWindow, hops []Hop) bool {
	if len(hops) < 2 {
		return true
	}
	for _, h := range hops {
		dims := []evidence.Dimension{swtele.DimNeighbors, swtele.DimInterfaces, swtele.DimSTP}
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
			*w = w.add(at)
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
			win = win.add(step.ObservedAt)
		}
	}
	return win.last.Sub(win.first) <= t.x.ObservationSkew()
}

func (t *Tracer) endpointWindow(win sampleWindow, end locate.Location) (sampleWindow, bool) {
	if end.Confidence == locate.Device && len(end.Owners) == 1 {
		d := t.l.Device(end.Owners[0].Mgmt)
		at := d.CollectedAt(swtele.DimAddresses)
		if at.IsZero() {
			return win, false
		}
		win = win.add(at)
		return win, true
	}
	for _, p := range end.Access {
		if p.ObservedAt.IsZero() || p.RoleObservedAt.IsZero() {
			return win, false
		}
		win = win.add(p.ObservedAt).add(p.RoleObservedAt)
	}
	for _, b := range end.Bindings {
		win = win.add(b.ObservedAt)
	}
	return win, true
}
