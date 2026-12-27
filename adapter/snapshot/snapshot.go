// Package snapshot reads captures from a netops snapshot directory: one
// <mgmt-ip>/ subdirectory per device holding NN-<command>.txt files and
// their .json sidecars.
package snapshot

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/gatework/netops/v2/capture"
	nsnap "github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/swtele/ledger"
)

// Dir is a snapshot directory.
type Dir struct {
	root string
}

// Open returns the snapshot directory at root.
func Open(root string) (*Dir, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	return &Dir{root: abs}, nil
}

// Name returns the directory path.
func (d *Dir) Name() string { return d.root }

// Hosts lists the device addresses in the directory.
func (d *Dir) Hosts(ctx context.Context) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("snapshot: list hosts: %w", err)
	}
	names, err := nsnap.List(d.root)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	out := make([]netip.Addr, 0, len(names))
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("snapshot: list hosts: %w", err)
		}
		if a, err := netip.ParseAddr(filepath.Base(n)); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// Load reads the capture of host.
func (d *Dir) Load(ctx context.Context, host netip.Addr) (capture.Capture, error) {
	return d.load(ctx, host, nil)
}

func (d *Dir) load(ctx context.Context, host netip.Addr, keep func(string) bool) (capture.Capture, error) {
	if err := ctx.Err(); err != nil {
		return capture.Capture{}, fmt.Errorf("snapshot: %w", err)
	}
	dir := filepath.Join(d.root, host.String())
	// The netops reader verifies receipts and restores response order. Check
	// the directory identity as imports are outside the private store lock.
	before, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return capture.Capture{}, fmt.Errorf("snapshot: %w: %w", ledger.ErrNoInput, err)
	}
	if err != nil {
		return capture.Capture{}, fmt.Errorf("inspect source before reading: %w", err)
	}
	c, err := nsnap.ReadDirSome(ctx, dir, keep)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("snapshot: read outputs: %w", err)
	}
	after, err := os.Stat(dir)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("inspect source after reading: %w", err)
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		return capture.Capture{}, errors.New("snapshot: directory changed while reading numbered outputs")
	}
	return c, nil
}
