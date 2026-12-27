package workflow

import (
	"time"

	"github.com/gatework/netops/v2/cache"

	"github.com/gatework/netparse/observation"
)

// ProducerEvidence separates the producer's ordered observations from the
// strictly smaller set of commands safe to reuse as independent native reads.
type ProducerEvidence struct {
	Steps    []observation.Step
	Reusable map[string]cache.CommandReceipt
	Partial  bool
}

// EvaluateProducer checks the time window after the handoff adapter has
// matched every original command receipt to an output in capture order.
func EvaluateProducer(r *cache.Receipt, proofs []cache.CommandReceipt, start, end time.Time) (ProducerEvidence, bool) {
	out := ProducerEvidence{Reusable: map[string]cache.CommandReceipt{}, Partial: r.StorageFailure != "" || r.CloseFailure != ""}
	var ok bool
	out.Steps, ok = observation.ReceiptSteps(r, proofs)
	if !ok {
		return ProducerEvidence{}, false
	}
	seen := map[string]bool{}
	for _, p := range proofs {
		if p.Source != cache.SourceCollected && p.Source != cache.SourceReused || p.Failure == "" && p.ObservedAt.IsZero() || !p.ObservedAt.IsZero() && (p.ObservedAt.Before(start) || p.ObservedAt.After(end)) {
			return ProducerEvidence{}, false
		}
		p.ObservedAt = p.ObservedAt.UTC()
		if seen[p.Command] {
			// A multi-step procedure can produce two identical command observations.
			// Keep both in the evidence, but never choose one for a single read.
			delete(out.Reusable, p.Command)
		} else if p.Failure == "" {
			out.Reusable[p.Command] = p
		}
		seen[p.Command] = true
	}
	for _, dim := range r.Dimensions {

		for _, cr := range dim.Commands {
			out.Partial = out.Partial || cr.Failure != "" || cr.Source == cache.SourceUnavailable

		}
	}
	return out, true
}
