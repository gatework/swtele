package cli

import (
	"context"

	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/locate"
)

func (d *diagnosticSnapshot) observation() workflow.DiagnosticObservation {
	var bindings []locate.Location
	for _, l := range d.locations {
		bindings = append(bindings, l.Location)
	}
	r := d.result
	return workflow.DiagnosticObservation{Report: r.Report, Batch: r.Batch, Summary: r.Summary, Scope: d.scope,
		Locations: r.Locations, Bindings: bindings, Path: r.Path, Review: d.review, Gaps: r.Gaps}
}

func (d *diagnosticSnapshot) targetChanged(next *diagnosticSnapshot) bool {
	return d.observation().TargetChanged(next.observation())
}

func diagnosticComparison(before, after *diagnosticSnapshot, collected bool) *diagnosticReview {
	if collected {
		return workflow.CompareDiagnostics(before.observation(), after.observation(), false)
	}
	r := &diagnosticReview{BeforeBatch: before.result.Batch, AfterBatch: after.result.Batch, Before: before.result.Summary, After: after.result.Summary, Status: "incomplete"}
	if n := len(after.result.Stages); n > 0 && after.result.Stages[n-1].Status == "reused" {
		r.Status = "reused"
	}
	return r
}

func (a *app) compareDiagnosis(ctx context.Context, r *bootstrap.Resources, current *diagnosticSnapshot, o diagnosticOptions) error {
	previous, err := r.App.Open(ctx, o.compare, true)
	if err != nil {
		return friendly(err)
	}
	if !current.result.At.After(previous.Ledger.At) || previous.Ledger.At.IsZero() {
		return invalid("--compare 需要早于目标批次的故障批次")
	}
	// Each side uses its own comparison base for deltas and its own
	// observation time for address resolution. Never carry an old location.
	old := *a
	old.batch = previous.Ledger.Batch
	before, err := old.diagnosticSnapshot(ctx, r, previous, o, nil)
	if err != nil {
		return err
	}
	current.result.Review = workflow.CompareDiagnostics(before.observation(), current.observation(), true)
	switch current.result.Review.Status {
	case "incomplete":
		current.result.Gaps = append(current.result.Gaps, "未能建立完整的原问题对照，请核对原批次、采样时间和覆盖维度")
	case "target_changed":
		current.result.Gaps = append(current.result.Gaps, "端点、设备身份或路径发生变化，请确认当前对象后重新排查")
	}
	return nil
}
