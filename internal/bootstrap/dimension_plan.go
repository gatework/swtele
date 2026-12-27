package bootstrap

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// DimensionPlan freezes the inventory against a single parent ledger. Preview
// and execution use the same identities, capabilities and command compiler.
func (r *Resources) DimensionPlan(ctx context.Context, base *workflow.View, dims []evidence.Dimension, age time.Duration, positional, flags device.Selector) (CollectionPlan, []*swtele.Device, error) {
	plan := CollectionPlan{Devices: []PlannedDevice{}, Sources: []ledger.CollectionSource{}, Dimensions: dims}
	if r.runtime == nil {
		return plan, nil, workflow.ErrNoCollector
	}
	ids, err := r.runtime.Targets(flags, base.Ledger)
	if err != nil {
		return plan, nil, err
	}
	app := *r.App
	app.Refresher = r.runtime
	var targets []*swtele.Device
	var selected []device.Device
	for _, id := range ids {
		d := base.Ledger.ByMgmt(id.Mgmt)
		if !d.Matches(positional, id) {
			continue
		}
		if err := authorizeDevice(ctx, id); err != nil {
			return plan, nil, err
		}
		if d == nil || !d.SameObservation(id) {
			d = swtele.New(id, time.Time{})
		}
		targets = append(targets, d)
		selected = append(selected, id)
	}
	if len(targets) == 0 {
		return plan, nil, fmt.Errorf("清单中没有匹配的设备")
	}
	if err := collection.ValidateTargets(ctx, selected); err != nil {
		return plan, nil, err
	}
	pending := app.PendingDimensions(base, targets, dims, age)
	for i := range targets {
		id := selected[i]
		row := PlannedDevice{Device: id, Status: "planned"}
		supported := r.runtime.Dimensions(id.Platform)
		for _, dim := range dims {
			switch {
			case !slices.Contains(supported, dim):
				row.Unsupported = append(row.Unsupported, dim)
			case slices.Contains(pending[id.Mgmt], dim):
				row.Pending = append(row.Pending, dim)
			default:
				row.Reused = append(row.Reused, dim)
			}
		}
		if len(row.Pending) > 0 {
			row.Commands = vendors.CommandsFor(id.Platform, row.Pending, r.runtime.extra)
		}
		switch {
		case len(row.Unsupported) == len(dims):
			row.Status = "unsupported"
		case len(row.Pending) == 0:
			row.Status = "reused"
		}
		plan.Devices = append(plan.Devices, row)
	}
	return plan, targets, ctx.Err()
}
