package query

import (
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

type observationWindow topology.Window

func (w observationWindow) add(skew time.Duration, at time.Time) (observationWindow, bool) {
	next, ok := topology.Window(w).Add(at, skew)
	return observationWindow(next), ok
}

// evidence adds the data used for a join. If correlation is disabled,
// positive facts are still usable but failed dimensions never support a join.
func (w observationWindow) evidence(skew time.Duration, d *swtele.Device, dims ...evidence.Dimension) (observationWindow, bool) {
	for _, dim := range dims {
		if !d.Usable(dim) {
			return w, false
		}
		if skew > 0 {
			var ok bool
			w, ok = w.add(skew, d.CollectedAt(dim))
			if !ok {
				return w, false
			}
		}
	}
	return w, true
}
