package workflow

import (
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/priority"
)

// Unverified indicates missing or non-comparable evidence.
const Unverified = "unverified"

// DutyState compares two observations under the same assessment policy.
func DutyState(past *Review, r alert.Record) string {
	if past == nil {
		return Unverified
	}
	if i, ok := past.Index[r.Key]; ok {
		x := past.Ranked[i].Issue
		if !ChangesComparable(x, r.Issue) {
			return Unverified
		}
		if r.Priority < x.Priority || r.Severity > x.Severity || r.Critical && !x.Critical {
			return alert.Escalated
		}
		return alert.Ongoing
	}
	if past.Cleared(r.Issue, true) {
		return alert.New
	}
	return Unverified
}

// Recoveries counts missing findings without sufficient proof separately.
func (r *Review) Recoveries(past *Review, matches func(alert.Issue) bool) ([]alert.Record, int) {
	var uncertain int
	var round alert.Round
	for _, x := range past.Ranked {
		if _, found := r.Index[x.Issue.Key]; found {
			continue
		}
		if r.Cleared(x.Issue, false) {
			round.Issues = append(round.Issues, x.Issue)
		} else if matches(x.Issue) {
			uncertain++
		}
	}
	records := alert.Evaluate(alert.Snapshot{}, round)
	for i := range records {
		records[i].Disposition = alert.Recorded
		records[i].Count = 1
		records[i].Parent = ""
	}
	return records, uncertain
}

// FoldDigestRepeats keeps a P2 digest as a single item after watch has
// reserved the notification. Never merge independent high-priority events.
func FoldDigestRepeats(rows []alert.Record) {
	type scope struct{ site, rule string }
	first := map[scope]*alert.Record{}
	for i := range rows {
		r := &rows[i]
		if r.Priority != priority.P2 || r.Disposition != alert.Repeat || r.Parent != "" {
			continue
		}
		k := scope{r.Site, r.Rule}
		if p := first[k]; p != nil {
			r.Disposition, r.Parent = alert.Grouped, p.Key
			p.Count += r.Count
		} else {
			first[k] = r
		}
	}
}

// SelectedDecisions keeps the original decisions for the selected device generations.
func SelectedDecisions(records []alert.Record, devices []*swtele.Device) []alert.Record {
	identities := selectedIdentities(devices)
	var out []alert.Record
	for _, r := range records {
		if gen, ok := identities[r.Mgmt]; ok && gen == r.Generation {
			out = append(out, r)
		}
	}
	return out
}

func selectedIdentities(devices []*swtele.Device) map[string]string {
	ids := make(map[string]string, len(devices))
	for _, d := range devices {
		ids[d.Identity.Mgmt.String()] = swtele.ObservationKey(d.Identity)
	}
	return ids
}

// PendingReview returns unresolved high priority observations for this scope.
// Do not let an old silence or an identity change hide a fresh incident.
func (r *Review) PendingReview(devices []*swtele.Device, snapshot alert.Snapshot, now time.Time) []alert.Record {
	if len(snapshot.Active) == 0 {
		return nil
	}
	ids := selectedIdentities(devices)
	var pending []alert.Record
	for key, x := range snapshot.Active {
		if _, ok := r.Index[key]; ok || x.Priority > priority.P1 {
			continue
		}
		if id, ok := ids[x.Mgmt]; !ok || id != x.Generation || r.Cleared(x.Issue, false) {
			continue
		}
		x.SilenceID = x.MutedBy(snapshot.Silences, now)
		x.State, x.Disposition = Pending, alert.Recorded
		if x.SilenceID != "" {
			x.Disposition = alert.Silenced
		}
		pending = append(pending, x)
	}
	return pending
}
