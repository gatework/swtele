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
	app.Refresher = r.runtime.withRoutePeers()
	return &app
}

func (c *collector) withRoutePeers() *collector {
	online := *c
	online.liveDialer = func() (ops.Dialer, error) {
		dialer, err := c.liveDialer()
		if err != nil {
			return nil, err
		}
		return routePeerDialer{dialer, c.extra}, nil
	}
	return &online
}

type routePeerDialer struct {
	ops.Dialer
	extra bool
}

func (d routePeerDialer) Open(ctx context.Context, id device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	commands := vendors.CommandsFor(id.Platform, routePeerDimensions, d.extra)
	if len(commands) == 0 {
		return d.Dialer.Open(ctx, id, fn)
	}
	return d.Dialer.Open(ctx, id, func(ctx context.Context, s ops.Session) error {
		return fn(ctx, routePeerSession{s, commands})
	})
}

type routePeerSession struct {
	ops.Session
	peers []string
}

// The required commands run first. An unavailable peer command may leave
// the peer observation partial, while the successful routing table stays usable.
func (s routePeerSession) Collect(ctx context.Context, required []string) (capture.Capture, error) {
	c, err := s.Session.Collect(ctx, required)
	if err != nil || c.Empty() {
		return c, err
	}
	if err := ctx.Err(); err != nil {
		return c, err
	}
	optional, _ := s.Session.Collect(ctx, s.peers)
	c.Outputs = append(c.Outputs, optional.Outputs...)
	return c, ctx.Err()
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
