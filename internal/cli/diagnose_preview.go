package cli

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

// previewAction suggests the smallest native read for one confirmed subject.
// The diagnostic query is pinned independently of today's inventory. A missing
// or changed inventory can only suppress a suggestion, never invalidate a read.
func (a *app) previewAction(ctx context.Context, d *diagnosticSnapshot, o diagnosticOptions) *workflow.Action {
	if a.batch != "" || o.compare != "" || o.collect || d.result.ResultStatus() != "partial" ||
		d.ambiguous || d.unlocated() || len(d.result.Gaps) > 0 {
		return nil
	}
	p, ok := d.result.PrimarySubject()
	if !ok || len(d.scope[p.Mgmt]) == 0 {
		return nil
	}
	var dims []evidence.Dimension
	for _, c := range d.result.Checks {
		if c.Subject.Mgmt == p.Mgmt && c.State == diagnosis.Unknown && c.Dimension != "" && !slices.Contains(dims, c.Dimension) {
			dims = append(dims, c.Dimension)
		}
	}
	if len(dims) == 0 {
		return nil
	}
	requested, err := collection.ResolveDimensions(bootstrap.Capabilities(), dims)
	if err != nil {
		return nil
	}
	local := *a
	local.offline, local.res = true, nil
	r, err := local.openResources(ctx, bootstrap.Settings{ReadOnly: true, Query: true, ExistingInventory: true, Kind: "runtime", NativeOnly: true})
	if err != nil || r.Inventory == nil || r.Inventory.Len() < 2 || r.Data != d.s.r.Data || r.EnvironmentName() != d.s.r.EnvironmentName() {
		return nil
	}
	plan, _, err := r.DiagnosticPlan(ctx, d.base, []string{p.Mgmt}, o.sel.flags, o.filter.site, requested, o.maxAge)
	if err != nil || len(plan.Devices) != 1 || len(plan.Devices[0].Commands) == 0 {
		return nil
	}
	var missing []string
	for _, dim := range dims {
		if slices.Contains(plan.Devices[0].Pending, dim) {
			missing = append(missing, string(dim))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	args := map[string]any{"select": []string{"ip=" + p.Mgmt}, "native-only": true, "dimension": missing}
	if r.Environment != nil && a.env.boundEnvironment == nil {
		args["environment"] = r.Environment.Name
	}
	return &workflow.Action{Operation: "swtele.collect.preview", Arguments: args}
}
