package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/gofrs/flock"
)

var errStageChanged = errors.New("store: input stage ownership changed")

// cleanInputStages runs under stageLock. An old format, an unverified marker,
// or a busy lease never authorizes removal, regardless of directory age.
func cleanInputStages(ctx context.Context, parent *os.Root) error {
	entries, err := fs.ReadDir(parent.FS(), ".")
	if err != nil {
		return fmt.Errorf("list input stages: %w", err)
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("inspect input stages: %w", err)
		}
		if !e.IsDir() || !strings.HasPrefix(e.Name(), stagePrefix) {
			continue
		}
		owner, err := parent.Lstat(e.Name())
		if err != nil || !owner.IsDir() {
			continue
		}
		path := filepath.Join(e.Name(), stageMarker)
		info, err := parent.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(e.Name())) {
			continue
		}
		lease := flock.New(filepath.Join(parent.Name(), path), flock.SetFlag(os.O_RDWR))
		if ok, err := lease.TryLock(); err != nil || !ok {
			continue
		}
		if locked, err := lease.Stat(); err != nil || !os.SameFile(info, locked) {
			_ = lease.Close()
			continue
		}
		if err := releaseStage(ctx, parent, owner, lease); err != nil && !errors.Is(err, errStageChanged) {
			return err
		}
	}
	return nil
}

// releaseStage closes the lease while the directory lock still excludes
// competing collectors. This also lets Windows unlink the marker.
func releaseStage(ctx context.Context, parent *os.Root, owner os.FileInfo, lease *flock.Flock) error {
	locked, err := lease.Stat()
	if err := errors.Join(err, lease.Close()); err != nil {
		return fmt.Errorf("release stage lease: %w", err)
	}
	info, err := parent.Lstat(owner.Name())
	if err != nil || !info.IsDir() || !os.SameFile(owner, info) {
		return errStageChanged
	}
	root, err := parent.OpenRoot(owner.Name())
	if err != nil {
		return fmt.Errorf("open input stage: %w", err)
	}
	err = removeStageContents(ctx, root, owner, locked)
	if err := errors.Join(err, root.Close()); err != nil {
		return err
	}
	current, err := parent.Lstat(owner.Name())
	if err != nil || !os.SameFile(owner, current) {
		return errStageChanged
	}
	if err := parent.Remove(owner.Name()); err != nil {
		return fmt.Errorf("remove empty input stage: %w", err)
	}
	return nil
}

// Keep the marker until every capture has been removed. An interrupted
// cleanup can resume on the next collection without following a replaced path.
func removeStageContents(ctx context.Context, root *os.Root, owner, locked os.FileInfo) error {
	info, err := root.Stat(".")
	if err != nil || !os.SameFile(owner, info) {
		return errStageChanged
	}
	marker, err := root.Lstat(stageMarker)
	if err != nil || !marker.Mode().IsRegular() || !os.SameFile(locked, marker) || marker.Size() != int64(len(owner.Name())) {
		return errStageChanged
	}
	body, err := root.ReadFile(stageMarker)
	if err != nil || string(body) != owner.Name() {
		return errStageChanged
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return fmt.Errorf("list stage captures: %w", err)
	}
	for _, e := range entries {
		if e.Name() != stageMarker && (!e.IsDir() || !stageHost(e.Name())) {
			return errStageChanged
		}
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("remove staged captures: %w", err)
		}
		if e.Name() != stageMarker {
			if err := root.RemoveAll(e.Name()); err != nil {
				return fmt.Errorf("remove staged capture: %w", err)
			}
		}
	}
	if err := root.Remove(stageMarker); err != nil {
		return fmt.Errorf("remove stage marker: %w", err)
	}
	return nil
}

// snapshot.WriteDir may be interrupted while writing .<host>.<random>.
func stageHost(name string) bool {
	if tmp, ok := strings.CutPrefix(name, "."); ok {
		i := strings.LastIndexByte(tmp, '.')
		if i <= 0 || i == len(tmp)-1 || strings.Trim(tmp[i+1:], "0123456789") != "" {
			return false
		}
		name = tmp[:i]
	}
	ip, err := netip.ParseAddr(name)
	return err == nil && ip.Zone() == "" && ip.Unmap().String() == name
}
