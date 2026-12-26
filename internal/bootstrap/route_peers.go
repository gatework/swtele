package bootstrap

import (
	"context"
	"net/netip"
	"slices"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/ops"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/vendors"
)

var routePeerDimensions = []evidence.Dimension{swtele.DimOSPF, swtele.DimBGP}

// RouteCollectionApp adds protocol evidence to an explicit route collection
// without changing the dimensions used to validate or reuse the saved batch.
func (r *Resources) RouteCollectionApp() *workflow.App {
	if r.runtime == nil || r.App.Refresher != r.runtime {
		return r.App
	}
	app := *r.App
	online := *r.runtime
	online.routePeers = true
	app.Refresher = &online
	return &app
}

// Route peers are a second stage of the same authorized session. Neither a
// stale nor a failed optional table invalidates the required forwarding reads.
type routePeerProbes struct {
	ops.Probes
	extra bool
}

var _ ops.OptionalProbes = routePeerProbes{}

func (p routePeerProbes) OptionalCommands(d device.Device) []string {
	return vendors.CommandsFor(d.Platform, routePeerDimensions, p.extra)
}

// Only projected, inventory-scoped cache stores may supplement a route read.
// LoadCommands reads the bodies of the requested protocols only.
func (r *Resources) cachedRoutePeers(ctx context.Context, id device.Device, commands []string) []capture.Output {
	if len(commands) == 0 {
		return nil
	}
	store, ok := r.runtime.snapshots.(interface {
		ValidateDevice(d device.Device) error
		LoadCommands(ctx context.Context, host netip.Addr, commands []string) (capture.Capture, bool, error)
	})
	if !ok || store.ValidateDevice(id) != nil {
		return nil
	}
	c, found, err := store.LoadCommands(ctx, id.Mgmt, commands)
	if err != nil || !found || c.Host.Unmap() != id.Mgmt.Unmap() || c.DeviceKey != "" && c.DeviceKey != cache.DeviceKey(id, id.Labels["view"]) {
		return nil
	}
	return slices.DeleteFunc(c.Outputs, func(o capture.Output) bool { return o.RecordedAt.IsZero() })
}
