package alert

import (
	"cmp"
	"slices"
	"time"

	"github.com/gatework/swtele/priority"
)

// Evaluate predicts the decisions without mutating the snapshot. Only explicit
// verified recoveries close an incident. No sample means no state transition.
func Evaluate(snapshot Snapshot, round Round) []Record {
	latest := make(map[string]int, len(round.Issues))
	for i := range round.Issues {
		x := &round.Issues[i]
		if j, ok := latest[x.Key]; ok {
			old := &round.Issues[j]
			if x.ObservedAt.Before(old.ObservedAt) || x.ObservedAt.Equal(old.ObservedAt) && !raises(*old, *x) {
				continue
			}
		}
		latest[x.Key] = i
	}
	out := make([]Record, 0, len(latest)+len(round.Resolved))
	for key, i := range latest {
		last := snapshot.Active[key]
		r := observe(last, round.Issues[i], round.At)
		r.Disposition = decide(last, &r, snapshot.Silences, round)
		out = append(out, r)
	}
	for _, key := range round.Resolved {
		r, ok := snapshot.Active[key]
		if _, present := latest[key]; present || !ok {
			continue
		}
		latest[key] = -1
		r.State, r.Disposition, r.Parent, r.Count = Resolved, Recorded, "", 1
		r.SilenceID = r.MutedBy(snapshot.Silences, round.At)
		if r.SilenceID == "" && !r.PendingFresh && !r.LastNotified.IsZero() && r.Priority <= priority.P1 {
			r.Disposition = Notify
		}
		out = append(out, r)
	}
	slices.SortFunc(out, order)
	group(out, snapshot, round)
	return out
}

func order(a, b Record) int {
	switch {
	case a.Priority != b.Priority:
		return cmp.Compare(a.Priority, b.Priority)
	case a.Primary != b.Primary:
		if a.Primary {
			return -1
		}
		return 1
	default:
		return cmp.Compare(a.Key, b.Key)
	}
}

func raises(previous, current Issue) bool {
	return current.Priority < previous.Priority || current.Priority == previous.Priority && (current.Critical && !previous.Critical || current.Severity > previous.Severity)
}

func observe(prev Record, x Issue, at time.Time) Record {
	if prev.Key == "" || prev.Generation != x.Generation {
		return Record{Issue: x, FirstSeen: x.ObservedAt, LastSeen: x.ObservedAt, Occurrences: 1, Highest: x.Priority, State: New, Count: 1}
	}
	r := prev
	r.State, r.Parent, r.Count, r.SilenceID = Ongoing, "", 1, ""
	// A policy or dependency change can upgrade the very same observation.
	// Neither a replay nor a reclassification increases the sample count.
	upgrade := raises(prev.Issue, x)
	if x.ObservedAt.Before(prev.LastSeen) || x.ObservedAt.Equal(prev.LastSeen) && !upgrade {
		return r
	}
	r.Issue, r.LastSeen, r.Highest = x, x.ObservedAt, min(prev.Highest, x.Priority)
	if x.ObservedAt.After(prev.LastSeen) {
		r.Occurrences++
	}
	if upgrade {
		r.State, r.EscalatedAt = Escalated, at
	}
	return r
}

func decide(last Record, r *Record, muted []Silence, round Round) string {
	if r.SilenceID = r.MutedBy(muted, round.At); r.SilenceID != "" {
		r.PendingFresh = true
		return Silenced
	}
	// A collector or notifier may have been offline for the whole window.
	// Hide only *active* silences. Delayed evidence stays visible but cannot
	// page an operator or serve as the primary fault of a fresh observation.
	if r.MutedDuring(muted, r.LastSeen, round.At) != "" {
		r.PendingFresh = true
		return Repeat
	}
	if r.State == Ongoing && !r.LastSeen.After(last.LastSeen) {
		return Repeat
	}
	r.PendingFresh = false
	switch {
	case r.Priority > priority.P2:
		return Recorded
	case r.Priority == priority.P2:
		return Digest
	case r.State == Escalated:
		return Notify
	case last.Parent != "" || r.LastNotified.IsZero() ||
		round.At.Sub(r.LastNotified) >= round.Policy.interval(r.Priority) || resumed(last, r, muted):
		return Notify
	default:
		return Repeat
	}
}

// The first fresh sample after maintenance starts a new reminder interval,
// even when no watch cycle ran while muted. This also supersedes old retries
// before they can mark the fresh incident as still waiting for evidence.
func resumed(last Record, current *Record, silences []Silence) bool {
	return last.PendingFresh || !last.LastSeen.IsZero() && current.MutedDuring(silences, last.LastSeen, current.LastSeen) != ""
}

func (p Policy) interval(level priority.Level) time.Duration {
	if level == priority.P0 {
		return cmp.Or(p.P0, 15*time.Minute)
	}
	if level == priority.P1 {
		return cmp.Or(p.P1, time.Hour)
	}
	return cmp.Or(p.P2, 4*time.Hour)
}

type digestKey struct{ site, rule string }

// group works only with direct dependencies supplied by the topology engine.
// Never turn a coincident event, pre-existing incident or P0 into a symptom.
func group(out []Record, snapshot Snapshot, round Round) {
	anchors := map[string]*Record{}
	digests := map[digestKey]*Record{}
	lastDigest := map[digestKey]time.Time{}
	for _, r := range snapshot.Active {
		if r.Priority == priority.P2 {
			k := digestKey{r.Site, r.Rule}
			if r.LastNotified.After(lastDigest[k]) {
				lastDigest[k] = r.LastNotified
			}
		}
	}
	for i := range out {
		r := &out[i]
		if r.State == Resolved || r.PendingFresh {
			continue
		}
		if r.Group != "" && associate(r, anchors) {
			continue
		}
		if r.Disposition == Digest {
			k := digestKey{r.Site, r.Rule}
			if first := digests[k]; first != nil {
				r.Parent, r.Disposition = first.Key, Grouped
				first.Count++
			} else if recent := lastDigest[k]; !recent.IsZero() && round.At.Sub(recent) < round.Policy.interval(priority.P2) &&
				r.State != Escalated && !resumed(snapshot.Active[r.Key], r, snapshot.Silences) {
				r.Disposition = Repeat
			} else {
				digests[k] = r
			}
		}
		if r.Disposition == Notify || r.Disposition == Digest {
			r.LastNotified = round.At
		}
	}
}

func associate(r *Record, anchors map[string]*Record) bool {
	root := anchors[r.Group]
	if root == nil {
		if r.Primary {
			anchors[r.Group] = r
		}
		return false
	}
	if r.Priority == priority.P0 || r.State == Escalated || r.FirstSeen.Before(root.FirstSeen) {
		return false
	}
	r.Parent, r.Disposition = root.Key, Inhibited
	if r.Primary {
		r.Disposition = Grouped
	}
	root.Count++
	return true
}
