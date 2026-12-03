package snapshot

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"

	"github.com/gatework/netops/capture"
	nsnap "github.com/gatework/netops/store/snapshot"
)

// LoadCommands reads selected bodies without taking a writer lock on a retained source.
func (d *Dir) LoadCommands(ctx context.Context, host netip.Addr, commands []string) (capture.Capture, error) {
	c, err := nsnap.ReadDirSome(ctx, filepath.Join(d.root, host.String()), func(cmd string) bool {
		return slices.Contains(commands, cmd)
	})
	if err != nil {
		return capture.Capture{}, fmt.Errorf("snapshot: read selected commands: %w", err)
	}
	if !c.Host.IsValid() {
		c.Host = host
	}
	return c, nil
}
