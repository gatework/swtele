// Package snapshot reads captures from a netops snapshot directory: one
// <mgmt-ip>/ subdirectory per device holding NN-<command>.output files and
// their .json sidecars.
package snapshot

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	nsnap "github.com/gatework/netops/store/snapshot"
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
func (d *Dir) Hosts(context.Context) ([]netip.Addr, error) {
	names, err := nsnap.List(d.root)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	out := make([]netip.Addr, 0, len(names))
	for _, n := range names {
		if a, err := netip.ParseAddr(filepath.Base(n)); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// RecordedDevice returns the historical identity only when the receipt is
// bound to these capture bytes. Older unkeyed directories remain readable.
func (d *Dir) RecordedDevice(ctx context.Context, c capture.Capture) (device.Device, bool, error) {
	if c.DeviceKey == "" {
		return device.Device{}, false, nil
	}
	st, ok, err := nsnap.ReadStatus(ctx, d.root, c.Host)
	if err != nil || !ok || st.Receipt == nil {
		return device.Device{}, false, err
	}
	id := st.Receipt.Device.Normalize()
	if err := id.Validate(); err != nil || st.Receipt.DeviceKey() != c.DeviceKey {
		return device.Device{}, false, fmt.Errorf("snapshot: inconsistent device identity for %s", c.Host)
	}
	return id, true, nil
}

// Load reads the capture of host.
func (d *Dir) Load(ctx context.Context, host netip.Addr) (capture.Capture, error) {
	c, err := readNumbered(ctx, filepath.Join(d.root, host.String()))
	if err != nil {
		return capture.Capture{}, fmt.Errorf("snapshot: %w", err)
	}
	if !c.Host.IsValid() {
		c.Host = host
	}
	return c, nil
}
