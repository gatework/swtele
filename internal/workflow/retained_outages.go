package workflow

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/priority"
)

// RetainOutages continues a known outage after the down link has aged out
// of both neighbor tables. Only fresh physical status renews it. A missing
// observation remains pending in the alert store and cannot issue reminders.
// Historical callers must supply only evidence from that exact batch.
func (r *Review) RetainOutages(snapshot alert.Snapshot) {
	for _, key := range slices.Sorted(maps.Keys(snapshot.Active)) {
		prev := snapshot.Active[key]
		if _, exists := r.Index[key]; exists || prev.Key != key || prev.Rule != string(priority.LinkDown) {
			continue
		}
		a, ok := r.devices[prev.Mgmt]
		if !ok || swtele.ObservationKey(a.Device.Identity) != prev.Generation || !a.coverage.Complete(swtele.DimInterfaces) {
			continue
		}
		var p proof
		if json.Unmarshal(prev.Proof, &p) != nil || p.Policy != r.policy {
			continue
		}
		parts := p.Subject.Parts()
		f := assess.Finding{Fields: p.Fields}
		if len(parts) != 2 || parts[1].Kind != "interface" || swtele.InterfaceKey(parts[1].Key) != swtele.InterfaceKey(prev.Port) ||
			fieldValue(f, "mgmt") != prev.Mgmt {
			continue
		}
		wasEdge := fieldValue(f, "criterion") == string(swtele.ModeAccess)
		if ranked, ok := r.retainedLink(a.Device, prev, wasEdge); ok {
			p.Samples = []time.Time{ranked.Issue.ObservedAt}
			body, err := json.Marshal(p)
			if err != nil {
				continue
			}
			ranked.Issue.Proof = body
			r.Index[key] = len(r.Ranked)
			r.Ranked = append(r.Ranked, ranked)
		}
	}
}

// ContinueLinks keeps a proven UP-to-DOWN transition visible on a
// subsequent DOWN sample even when watch has not recorded a decision.
// RetainOutages rechecks the generation, policy, sample clock and port.
func (r *Review) ContinueLinks(past *Review) {
	active := map[string]alert.Record{}
	for _, x := range past.Ranked {
		if x.Finding.Rule == priority.LinkDown {
			active[x.Issue.Key] = alert.Record{Issue: x.Issue, FirstSeen: x.Issue.ObservedAt, LastSeen: x.Issue.ObservedAt}
		}
	}
	r.RetainOutages(alert.Snapshot{Active: active})
}

func (r *Review) retainedLink(d *swtele.Device, prev alert.Record, wasEdge bool) (Ranked, bool) {
	at := d.CollectedAt(swtele.DimInterfaces)
	if at.IsZero() || at.Before(prev.LastSeen) || at.Before(prev.ObservedAt) {
		return Ranked{}, false
	}
	i := d.Interfaces.Get(prev.Port)
	if i == nil || i.Kind != swtele.KindPhysical || i.Admin != swtele.StateUp || i.Oper != swtele.StateDown || i.DownCause == swtele.CauseAdmin ||
		!wasEdge && i.Switching != nil && i.Switching.Mode == swtele.ModeAccess {
		return Ranked{}, false
	}
	x := prev.Issue
	// Keep the urgency, not an unverified causal link to other incidents.
	x.Group, x.Primary, x.ObservedAt = "", false, at.UTC()
	x.Site, x.Role, x.Port = d.Identity.Site, d.Identity.Role, i.Name
	f := assess.Finding{
		Rule: priority.LinkDown, Severity: x.Severity, Category: assess.CategoryRuntime, Title: x.Summary,
		Subject: assess.NewSubject("device", d.Name()).Child("interface", i.Name),
		Fields:  []evidence.Field{{Key: "mgmt", Value: x.Mgmt}},
		Detail:  "接口仍为管理 UP、运行 DOWN，历史影响范围待复核",
	}
	x.Subject = f.Subject.String()
	rank := r.engine.Evaluate(d, f)
	rank.Priority, rank.Critical, rank.Group, rank.Primary = x.Priority, x.Critical, "", false
	rank.Impact = f.Detail
	rank.Reasons = append(rank.Reasons, "沿用未恢复问题的优先级，首次发现于 "+prev.FirstSeen.UTC().Format(time.RFC3339))
	return Ranked{Issue: x, Finding: f, Rank: rank}, true
}
