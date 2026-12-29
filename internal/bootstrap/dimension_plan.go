package bootstrap

import (
	"context"
	"path/filepath"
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
	age = r.ReuseAge(age, false)
	plan := CollectionPlan{Kind: "runtime", InventorySize: r.Inventory.Len(), Devices: []PlannedDevice{}, Sources: []ledger.CollectionSource{}, Dimensions: dims}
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
		return plan, nil, ErrNoTargets
	}
	if err := collection.ValidateTargets(ctx, selected); err != nil {
		return plan, nil, err
	}
	// A dry run has no writable cache. Use the verified directory reader
	// without initializing the store or acquiring a writer's recovery lock.
	dir := filepath.Join(r.Data, "raw")
	if r.runtime.raw != nil {
		dir = r.runtime.raw.Root()
	}
	raw, err := Source(dir)
	if err != nil {
		return plan, nil, err
	}
	pending, err := app.PendingDimensions(ctx, base, targets, dims, age, raw)
	if err != nil {
		return plan, nil, err
	}
	for _, id := range selected {
		plan.Devices = append(plan.Devices, r.runtime.plannedDevice(id, dims, pending[id.Mgmt]))
	}
	return plan, targets, ctx.Err()
}

func (c *collector) plannedDevice(id device.Device, dims, pending []evidence.Dimension) PlannedDevice {
	row := PlannedDevice{Device: id, Status: "planned"}
	supported := c.Dimensions(id.Platform)
	for _, dim := range dims {
		switch {
		case !slices.Contains(supported, dim):
			row.Unsupported = append(row.Unsupported, dim)
		case slices.Contains(pending, dim):
			row.Pending = append(row.Pending, dim)
		default:
			row.Reused = append(row.Reused, dim)
		}
	}
	if len(row.Pending) > 0 {
		row.Commands = vendors.CommandsFor(id.Platform, row.Pending, c.extra)
	}
	switch {
	case len(row.Unsupported) == len(dims):
		row.Status = "unsupported"
	case len(row.Pending) == 0:
		row.Status = "reused"
	}
	return row
}
