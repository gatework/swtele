// Package observations imports fabric and wireless evidence from saved command snapshots.
package observations

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/swtele/overlay"
)

// Read imports one named fabric or wireless network. All command times come from
// snapshot receipts. Resolve latest once so a concurrent publication cannot mix batches.
func Read(ctx context.Context, kind overlay.Kind, origin, dir string) (overlay.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return overlay.Snapshot{}, fmt.Errorf("observations: %w", err)
	}
	if kind != overlay.Fabric && kind != overlay.Wireless || strings.TrimSpace(origin) == "" || dir == "" {
		return overlay.Snapshot{}, errors.New("observations: invalid source kind, origin or directory")
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return overlay.Snapshot{}, fmt.Errorf("observations: source: %w", err)
	}
	dirs, err := snapshot.List(dir)
	if err != nil {
		return overlay.Snapshot{}, fmt.Errorf("observations: source: %w", err)
	}
	s := overlay.Snapshot{Kind: kind, Origin: origin}
	for _, d := range dirs {
		read := snapshot.ReadDirSome
		if kind == overlay.Fabric {
			read = snapshot.ReadLegacyDir
		}
		c, err := read(ctx, d, nil)
		if err != nil {
			return overlay.Snapshot{}, fmt.Errorf("observations: %w", err)
		}
		if kind == overlay.Fabric {
			addFabric(ctx, &s, c)
		} else {
			addWireless(&s, c)
		}
	}
	var known bool
	for _, e := range s.Evidence {
		if e.Status != evidence.StatusNotRequested {
			known = true
		}
		if e.At.After(s.At) {
			s.At = e.At
		}
	}
	if err := ctx.Err(); err != nil {
		return overlay.Snapshot{}, fmt.Errorf("observations: %w", err)
	}
	if !known {
		return overlay.Snapshot{}, fmt.Errorf("observations: no %s command receipts", kind)
	}
	return s, nil
}
