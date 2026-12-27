package topology

import "time"

// Window bounds all observations used in one correlation. Copying the
// value keeps alternative paths independent. Its zero value is empty.
type Window struct {
	First, Last time.Time
}

// With includes an optional sample, leaving the bounds unchanged if absent.
func (w Window) With(at time.Time) Window {
	if at.IsZero() {
		return w
	}
	if w.First.IsZero() || at.Before(w.First) {
		w.First = at
	}
	if w.Last.IsZero() || at.After(w.Last) {
		w.Last = at
	}
	return w
}

// Add includes a required sample. Missing times fail even if the limit is
// disabled. Callers that allow untimed evidence must explicitly opt out.
func (w Window) Add(at time.Time, limit time.Duration) (Window, bool) {
	w = w.With(at)
	return w, !at.IsZero() && w.Within(limit)
}

// Within reports whether the whole interval fits the configured limit.
func (w Window) Within(limit time.Duration) bool {
	return limit <= 0 || w.Last.Sub(w.First) <= limit
}
