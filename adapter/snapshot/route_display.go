package snapshot

import (
	"context"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/capture"
)

// LoadCommands reads selected bodies without taking a writer lock on a retained source.
func (d *Dir) LoadCommands(ctx context.Context, host netip.Addr, commands []string) (capture.Capture, error) {
	return d.load(ctx, host, func(cmd string) bool {
		return slices.Contains(commands, cmd)
	})
}
