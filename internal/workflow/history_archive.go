package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func archiveAssess(ctx context.Context, v *View, policy assess.Policy) ([]history.Risk, error) {
	m := v.Manifest
	failed := m.Failed
	if m.Refreshed != nil {
		failed = m.Refreshed.Failed
	}
	refreshed := map[string]bool{}
	if m.Refreshed != nil {
		for _, host := range m.Refreshed.Hosts {
			refreshed[host] = true
		}
	}
	round := m.Round()
	var actual []*swtele.Device
	var out []history.Risk
	for _, d := range v.Ledger.Devices() {
		host := d.Identity.Mgmt.String()
		if m.Refreshed != nil && !refreshed[host] {
			if !slices.Contains(failed, host) {
				out = append(out, history.Risk{DeviceID: d.Identity.Normalize().ID, Mgmt: host, Scope: "inherited"})
			}
			continue
		}
		source := *d
		if m.Refreshed != nil {
			source.Coverage = roundCoverage(d, round)
		}
		actual = append(actual, &source)
	}
	for _, h := range failed {
		if !refreshed[h] {
			out = append(out, history.Risk{Mgmt: h, Scope: "failed"})
		}
	}
	selected := v.ForDevices(actual, nil)
	assessments, err := selected.Assess(ctx, policy, nil)
	if err != nil {
		return nil, err
	}
	scope := "observed"
	if m.ReplayedFrom != "" {
		scope = "replayed"
	}
	for _, r := range assessments {
		out = append(out, history.Risk{DeviceID: r.Device.Identity.Normalize().ID, Scope: scope, Mgmt: r.Device.Identity.Mgmt.String(), Coverage: r.Device.Coverage, Assessment: r.Assessment})
	}
	return out, nil
}

func roundCoverage(d *swtele.Device, round ledger.Round) evidence.Coverage {
	var c evidence.Coverage
	for _, dim := range d.Coverage.Dimensions() {
		if status := round.Status(d, dim); status != evidence.StatusNotRequested {
			c = c.With(dim, status)
		}
	}
	return c
}

// ProjectArchive binds the assessments and differences to their actual comparison batch.
func ProjectArchive(ctx context.Context, v *View, previous *View, policy assess.Policy, source string, snap metrics.Snapshot) (history.Projection, error) {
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
	p.Policy = string(evidence.DigestOf(b))
	if previous != nil {
		p.Previous = previous.Ledger.Batch
		v = v.WithPrevious(previous)
		p.Changes = delta.Compare(delta.Batch{Ledger: previous.Ledger, Manifest: previous.Manifest}, delta.Batch{Ledger: v.Ledger, Manifest: v.Manifest}, nil, nil).Changes
	}
	p.Risks, err = archiveAssess(ctx, v, policy)
	return p, err
}
