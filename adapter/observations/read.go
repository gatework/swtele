// Package observations imports fabric and wireless evidence from saved command snapshots.
package observations

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	fdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/wireless/vendors/h3c"

	"github.com/gatework/swtele/overlay"
)

// Read imports one named network. Resolve latest once for the entire snapshot.
func Read(ctx context.Context, kind overlay.Kind, origin, dir string) (overlay.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return overlay.Snapshot{}, fmt.Errorf("observations: %w", err)
	}
	if strings.TrimSpace(origin) == "" || dir == "" || kind != overlay.Fabric && kind != overlay.Wireless {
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
		c, err := ReadDevice(ctx, d, kind, false, nil)
		if err != nil {
			return overlay.Snapshot{}, err
		}
		AppendDevice(ctx, &s, c)
	}
	if err := ctx.Err(); err != nil {
		return overlay.Snapshot{}, fmt.Errorf("observations: %w", err)
	}
	if len(s.Evidence) == 0 {
		return overlay.Snapshot{}, fmt.Errorf("observations: no %s command receipts", kind)
	}
	return s, nil
}

// ReadDevice reads the commands used by the observation projection and any
// additional reads the caller can reuse. A live producer must use modern sidecars.
func ReadDevice(ctx context.Context, dir string, kind overlay.Kind, live bool, extra func(string) bool) (capture.Capture, error) {
	return ReadCommands(ctx, dir, kind, live, func(cmd string) bool { return ProjectionCommand(kind, cmd) || extra != nil && extra(cmd) })
}

// ReadCommands loads only the selected bodies from a single exported device.
func ReadCommands(ctx context.Context, dir string, kind overlay.Kind, live bool, wanted func(string) bool) (capture.Capture, error) {
	if err := ctx.Err(); err != nil {
		return capture.Capture{}, fmt.Errorf("observations: %w", err)
	}
	if live {
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil || resolved != dir {
			return capture.Capture{}, errors.New("observations: invalid producer directory")
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("observations: device directory: %w", err)
	}
	if !info.IsDir() {
		return capture.Capture{}, errors.New("observations: invalid device directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("observations: device directory: %w", err)
	}
	for _, entry := range entries {
		ext := filepath.Ext(entry.Name())
		if (ext == ".json" || ext == ".output" || ext == ".txt") && !entry.Type().IsRegular() {
			return capture.Capture{}, errors.New("observations: invalid snapshot file")
		}
	}
	read := snapshot.ReadDirSome
	if kind == overlay.Fabric && !live {
		read = snapshot.ReadLegacyDir
	}
	return read(ctx, dir, wanted)
}

var fabricCommands = func() map[string]bool {
	cmds := make(map[string]bool)
	for _, p := range nxos.Probes() {
		switch p.Dimension {
		case fdevice.DimConfig, fdevice.DimNVEPeers, fdevice.DimNVEVNIs, fdevice.DimVPC, fdevice.DimMACs, fdevice.DimL2Routes, fdevice.DimMACIPs:
			cmds[p.Command] = true
		}
	}
	return cmds
}()

// ProjectionCommand reports which original device commands supply indexed observations.
func ProjectionCommand(kind overlay.Kind, command string) bool {
	if kind == overlay.Wireless {
		return command == h3c.CommandClients || command == h3c.CommandAccessPoints
	}
	return fabricCommands[command]
}

// AppendDevice returns whether any observation is usable and whether all applicable
// projections are complete. A complete configuration can prove a Fabric feature absent.
func AppendDevice(ctx context.Context, s *overlay.Snapshot, c capture.Capture) (usable, complete bool) {
	c.Outputs = slices.DeleteFunc(slices.Clone(c.Outputs), func(o capture.Output) bool { return !ProjectionCommand(s.Kind, o.Command) })
	if len(c.Outputs) == 0 {
		return false, false
	}
	from := len(s.Evidence)
	var cfg *fdevice.Config
	if s.Kind == overlay.Fabric {
		cfg = addFabric(ctx, s, c)
	} else {
		addWireless(s, c)
	}
	complete = true
	for _, e := range s.Evidence[from:] {
		if e.Status == evidence.StatusNotRequested && nxos.Absent(cfg, e.Dimension) {
			continue
		}
		usable = usable || e.Status.Usable()
		complete = complete && e.Status.Complete() && !e.At.IsZero()
		if e.At.After(s.At) {
			s.At = e.At
		}
	}
	return usable, usable && complete
}
