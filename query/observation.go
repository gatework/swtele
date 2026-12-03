package query

import (
	"time"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
)

type observationWindow struct{ first, last time.Time }

func (w observationWindow) add(skew time.Duration, at time.Time) (observationWindow, bool) {
	if at.IsZero() {
		return w, false
	}
	if w.first.IsZero() || at.Before(w.first) {
		w.first = at
	}
	if w.last.IsZero() || at.After(w.last) {
		w.last = at
	}
	return w, skew <= 0 || w.last.Sub(w.first) <= skew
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
