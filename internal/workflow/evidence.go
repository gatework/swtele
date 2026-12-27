package workflow

import (
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func unavailableSource(source cache.Source) bool {
	return source == cache.SourceUnavailable || source == cache.SourceFallback
}

func observationFrom(observation cache.DimensionReceipt, source cache.Source) cache.DimensionReceipt {
	if !unavailableSource(observation.Source) {
		observation.Source = source
	}
	observation.Commands = slices.Clone(observation.Commands)
	for i, cmd := range observation.Commands {
		if !unavailableSource(cmd.Source) {
			observation.Commands[i].Source = source
		}
	}
	return observation
}

// refreshAcquisition keeps the current query and the combined historical
// model separate. A command may also supply a dimension outside the request.
func (a *App) refreshAcquisition(full, current *swtele.Device, previous map[evidence.Dimension]cache.DimensionReceipt, attempt *cache.Receipt, combined, fresh capture.Capture) {
	parsedReceipt(attempt, current)
	requested := make(map[evidence.Dimension]bool, len(attempt.Dimensions))
	for _, observation := range attempt.Dimensions {
		requested[observation.Dimension] = true
		full.ObserveAcquisition(observation)
	}
	plan := ops.CommandSet{}
	var shared []evidence.Dimension
	for _, dim := range current.Coverage.Dimensions() {
		if requested[dim] {
			continue
		}
		if cmds := a.Refresher.Commands(current.Identity, dim); len(cmds) > 0 {
			plan[dim] = cmds
			shared = append(shared, dim)
		}
	}
	for dim, observation := range previous {
		if !requested[dim] && len(plan[dim]) == 0 {
			full.ObserveAcquisition(observationFrom(observation, cache.SourceStored))
		}
	}
	if len(shared) == 0 {
		return
	}
	receipt := ops.Receipt(current.Identity, plan, shared, fresh, cache.SourceCollected, nil)
	for _, observation := range receipt.Dimensions {
		current.ObserveAcquisition(observation)
		dim := observation.Dimension
		prior := previous[dim]
		stored := sharedObservation(full, plan, dim, prior, combined, fresh)
		full.ObserveAcquisition(stored)
	}
}

func sharedObservation(full *swtele.Device, plan ops.CommandSet, dim evidence.Dimension, prior cache.DimensionReceipt, combined, fresh capture.Capture) cache.DimensionReceipt {
	// Use the original command plan for a dimension inherited from the
	// parent. An unavailable command can still exist in the historical
	// raw capture from an older round; only a new answer can admit it.
	if len(prior.Commands) > 0 {
		plan[dim] = nil
		for _, cmd := range prior.Commands {
			plan[dim] = append(plan[dim], cmd.Command)
		}
	}
	admitted := combined
	if len(prior.Commands) > 0 {
		admitted.Outputs = nil
		for _, cmd := range prior.Commands {
			if out, ok := fresh.Output(cmd.Command); ok {
				admitted.Outputs = append(admitted.Outputs, out)
			} else if out, ok := combined.Output(cmd.Command); ok && !unavailableSource(prior.Source) && !unavailableSource(cmd.Source) {
				admitted.Outputs = append(admitted.Outputs, out)
			}
		}
	}
	stored := ops.Receipt(full.Identity, plan, []evidence.Dimension{dim}, admitted, cache.SourceStored, nil).Dimensions[0]
	for i, cmd := range stored.Commands {
		if _, updated := fresh.Output(cmd.Command); updated {
			stored.Commands[i].Source, stored.Source = cache.SourceCollected, cache.SourceCollected
		} else if len(prior.Commands) > 0 && unavailableSource(prior.Commands[i].Source) {
			stored.Commands[i] = prior.Commands[i]
		}
	}
	return stored
}

func verifiableDimension(dr cache.DimensionReceipt) bool {
	if ledger.DimensionConflict(dr) || !dr.Status.Complete() || !dr.Source.Available() || dr.Source == cache.SourceFallback {
		return false
	}
	proof := cache.SummarizeCommands(dr.Dimension, dr.Commands)
	return proof.Status.Complete() && proof.ObservedAt.Equal(dr.ObservedAt) && !slices.ContainsFunc(dr.Commands, func(cmd cache.CommandReceipt) bool {
		return cmd.Source == cache.SourceFallback
	})
}

// SameObservation requires the same ordered command witnesses. A stored
// observation can become reused without changing any physical evidence.
func SameObservation(a, b cache.DimensionReceipt) bool {
	if a.Dimension != b.Dimension || a.Identity != b.Identity || !a.ObservedAt.Equal(b.ObservedAt) || !verifiableDimension(a) || !verifiableDimension(b) {
		return false
	}
	return slices.EqualFunc(a.Commands, b.Commands, func(x, y cache.CommandReceipt) bool {
		return x.Command == y.Command && x.Digest == y.Digest && x.ObservedAt.Equal(y.ObservedAt) && x.Identity == y.Identity && x.CollectionID == y.CollectionID
	})
}
