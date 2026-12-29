package workflow

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/metrics"
)

func archiveAssess(ctx context.Context, v *View, policy assess.Policy, opts AssessmentOptions) ([]history.Risk, error) {
	m := v.Manifest
	failed := m.Failed
	if m.Refreshed != nil {
		failed = m.Refreshed.Failed
	}
	current := observations(v)
	var actual []*swtele.Device
	var out []history.Risk
	reported := make(map[string]bool, len(failed))
	for _, d := range v.Ledger.Devices() {
		if current.available(d) {
			actual = append(actual, d)
			continue
		}
		host := d.Identity.Mgmt.String()
		row := history.Risk{Mgmt: host, Scope: "failed"}
		if current.round.HostGap(host) == "out_of_scope" {
			row.DeviceID, row.Scope = d.Identity.Normalize().ID, "inherited"
		}
		reported[host] = true
		out = append(out, row)
	}
	for _, h := range failed {
		if !reported[h] {
			out = append(out, history.Risk{Mgmt: h, Scope: "failed"})
			reported[h] = true
		}
	}
	selected := v
	if v.Graph == nil || len(actual) != v.Ledger.Len() {
		selected = v.ForDevices(actual, nil)
	}
	assessments, err := selected.AssessWith(ctx, policy, nil, opts)
	if err != nil {
		return nil, err
	}
	scope := "observed"
	if m.ReplayedFrom != "" {
		scope = "replayed"
	}
	for _, r := range assessments {
		out = append(out, history.Risk{DeviceID: r.Device.Identity.Normalize().ID, Scope: scope, Mgmt: r.Device.Identity.Mgmt.String(), Coverage: r.coverage, Assessment: r.Assessment})
	}
	return out, nil
}

// ProjectArchive binds the assessments and differences to their actual comparison batch.
func ProjectArchive(ctx context.Context, v *View, previous *View, policy assess.Policy, source string, snap metrics.Snapshot, opts AssessmentOptions) (history.Projection, error) {
	p := history.Projection{Manifest: v.Manifest, Ledger: v.Ledger, Snapshot: snap, PolicySource: source}
	b, err := json.Marshal(policy)
	if len(v.Manifest.AssessPolicy) > 0 {
		b = v.Manifest.AssessPolicy
		policy, err = assess.DecodePolicy(b)
		p.PolicySource = "publication"
	}
	if err != nil {
		return p, fmt.Errorf("workflow: encode archive policy: %w", err)
	}
	if v.Manifest.LifecyclePolicy != nil {
		b = append(append(append([]byte(nil), b...), 0), v.Manifest.LifecyclePolicy...)
	}
	p.Policy = string(evidence.DigestOf(b))
	if previous != nil {
		p.Previous = previous.Ledger.Batch
		v = v.WithPrevious(previous)
		comparison := delta.Compare(delta.Batch{Ledger: previous.Ledger, Manifest: previous.Manifest}, delta.Batch{Ledger: v.Ledger, Manifest: v.Manifest}, nil, nil)
		p.Changes, p.Gaps = comparison.Changes, comparison.Gaps
	}
	p.Risks, err = archiveAssess(ctx, v, policy, opts)
	return p, err
}
