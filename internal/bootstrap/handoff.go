package bootstrap

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

func validCollectionID(kind overlay.Kind, id string) bool {
	suffix, ok := strings.CutPrefix(id, string(kind)+"-")
	if !ok || suffix == "" || len(suffix) > 128 {
		return false
	}
	for _, c := range suffix {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (round *CollectionRound) consumeCollection(ctx context.Context, rec *ledger.CollectionSource, selected map[netip.Addr]device.Device, start, end time.Time, live, dry bool) {
	r := round.res
	ref := environment.CollectionRef{ID: rec.CollectionID, Environment: r.boot.EnvironmentName(r.Environment), Module: rec.Kind}
	path, err := environment.Path(r.boot.DatabaseTarget(ref.Environment), ref.Environment)
	if err != nil {
		rec.Status, rec.Reason = "failed", "collection_unavailable"
		return
	}
	keys, err := environment.HandoffKeys(ctx, path, ref)
	if err != nil {
		rec.Status, rec.Reason = "failed", "collection_unavailable"
		return
	}
	// The member list is sorted. Never open command bodies for an identity
	// outside the selected inventory, even if its management address matches.
	kind := overlay.Kind(rec.Kind)
	seen := 0
	if !live {
		rec.Hosts = nil
	}
	for _, h := range slices.SortedFunc(maps.Keys(selected), netip.Addr.Compare) {
		d := selected[h]
		if !producerPlatform(kind, d) {
			continue
		}
		key := cache.DeviceKey(d, d.Labels["view"])
		if _, ok := slices.BinarySearch(keys, key); ok {
			if rec.DeviceKeys == nil {
				rec.DeviceKeys = make(map[string]string)
			}
			rec.DeviceKeys[h.String()] = key
			seen++
			if !live {
				rec.Hosts = append(rec.Hosts, h.String())
			}
		}
	}
	if len(rec.Hosts) == 0 {
		rec.Status, rec.Reason = "not_applicable", "outside_selection"
		return
	}
	if dry {
		rec.Reason = "pinned_collection"
		return
	}
	snap := overlay.Snapshot{Kind: kind, Origin: rec.Name}
	problems := map[string]string{}
	usable := 0
	for _, host := range rec.Hosts {
		d := selected[netip.MustParseAddr(host)]
		projected, reason := round.readHandoff(ctx, &snap, producerInput{path: path, ref: ref}, d, start, end, live)
		if projected {
			usable++
		}
		problems[host] = reason
	}
	if usable != 0 {
		round.snapshots = append(round.snapshots, snap)
	}
	finishSource(rec, usable, problems)
	if live && seen != len(keys) && rec.Reason == "" {
		rec.Status, rec.Reason = "partial", "producer_outside_selection"
	}
}

func (round *CollectionRound) readHandoff(ctx context.Context, snap *overlay.Snapshot, input producerInput, d device.Device, start, end time.Time, live bool) (bool, string) {
	key := cache.DeviceKey(d, d.Labels["view"])
	m, err := environment.LoadHandoff(ctx, input.path, input.ref, key)
	if err != nil {
		return false, "invalid_producer_receipt"
	}
	r := &m.Receipt
	if ledger.IdentityConflict(*r) || ledger.CaptureConflict(m.Capture) {
		return false, "identity_mismatch"
	}
	if !r.BatchStored || r.Source == cache.SourceUnavailable {
		if r.Failure != "" {
			return false, "producer_" + string(r.Failure)
		}
		return false, "producer_evidence_missing"
	}
	if r.Source != cache.SourceCollected && r.Source != cache.SourceReused {
		return false, "invalid_producer_receipt"
	}
	proofs, err := environment.MatchCommands(*r, m.Capture)
	if err != nil {
		return false, "invalid_producer_receipt"
	}
	observed, ok := workflow.EvaluateProducer(r, proofs, start, end)
	if !ok {
		return false, "invalid_producer_receipt"
	}
	projected, complete, err := observations.AppendProjection(ctx, snap, m.Capture.Host, observed.Steps, m.Projection)
	if err != nil {
		return false, "invalid_producer_projection"
	}
	if live {
		p := nativeProfile(d.Platform, round.res.Config.ExtraCommands)
		input.commands = map[string]cache.CommandReceipt{}
		for cmd, proof := range observed.Reusable {
			if nativeNeeds(p, cmd) && proof.Failure == "" {
				input.commands[cmd] = proof
			}
		}
		if len(input.commands) != 0 {
			round.inputs[key] = append(round.inputs[key], input)
		}
	}
	if r.Failure != "" {
		return projected, "producer_" + string(r.Failure)
	}
	if observed.Partial || !complete {
		return projected, "source_evidence_incomplete"
	}
	return projected, ""
}
