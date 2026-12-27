package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/swtele/ledger"
)

// Changed hosts occupy three temporary directories under raw. Until LATEST
// switches, old contains the previous generation and absent marks a host that
// had none. Each rename stays on the same filesystem and can be undone after
// a restart. Normal reads and writes take the same public snapshot host lock.
const pendingInputs = ".swtele-publish"

var batchName = regexp.MustCompile(`^-?[0-9]{4,}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}(?:_[0-9]+)?$`)

func (s *Store) inputDir() string {
	return filepath.Join(s.Root(), "raw", pendingInputs)
}

// Persist the private journal directory before allocating a numbered ledger
// directory. Until its batch marker exists, the allocation can only be empty.
func (s *Store) preparePublication() error {
	tx := s.inputDir()
	for _, area := range []string{"new", "old", "absent"} {
		if err := disk.PrepareDir(filepath.Join(tx, area)); err != nil {
			return err
		}
	}
	return errors.Join(disk.SyncDir(s.Root()), disk.SyncDir(filepath.Dir(tx)))
}

func (s *Store) installInputs(ctx context.Context, inputs []capture.Capture) error {
	if len(inputs) == 0 {
		return nil
	}
	tx := s.inputDir()
	hosts := make(map[netip.Addr]bool, len(inputs))
	order := make([]netip.Addr, 0, len(inputs))
	for _, c := range inputs {
		h := c.Host.Unmap()
		if !h.IsValid() || !filepath.IsLocal(h.String()) || filepath.Base(h.String()) != h.String() || hosts[h] {
			return errors.New("store: invalid or repeated input host")
		}
		hosts[h] = true
		order = append(order, h)
		if err := snapshot.WriteDir(ctx, filepath.Join(tx, "new", h.String()), c); err != nil {
			return err
		}
	}
	return s.installPrepared(ctx, order)
}

func (s *Store) installPrepared(ctx context.Context, hosts []netip.Addr) error {
	tx := s.inputDir()
	cache, err := snapshot.Open(filepath.Dir(tx))
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if err := withHost(ctx, cache, h, func() error { return installHost(ctx, tx, h.String()) }); err != nil {
			return err
		}
	}
	return nil
}

func withHost(ctx context.Context, cache *snapshot.Store, h netip.Addr, action func() error) error {
	lock, err := cache.Lock(ctx, h)
	if err != nil {
		return fmt.Errorf("store: lock input: %w", err)
	}
	defer func() { _ = lock.Close() }()
	return action()
}

func installHost(ctx context.Context, tx, h string) error {
	live := filepath.Join(filepath.Dir(tx), h)
	prior := live
	if _, err := os.Stat(prior); errors.Is(err, fs.ErrNotExist) {
		// An interrupted native snapshot swap can leave only its .old.
		prior = live + ".old"
	} else if err != nil {
		return fmt.Errorf("inspect prior input: %w", err)
	}
	err := moveInput(prior, filepath.Join(tx, "old", h))
	if errors.Is(err, fs.ErrNotExist) {
		if _, err := disk.WriteFile(ctx, filepath.Join(tx, "absent", h), nil); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := moveInput(filepath.Join(tx, "new", h), live); err != nil {
		return err
	}
	if prior == live {
		if err := os.RemoveAll(live + ".old"); err != nil {
			return fmt.Errorf("discard superseded native backup: %w", err)
		}
	}
	return nil
}

// Both directory entries must be durable before the next transaction step.
func moveInput(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return fmt.Errorf("move input generation: %w", err)
	}
	return errors.Join(disk.SyncDir(filepath.Dir(to)), disk.SyncDir(filepath.Dir(from)))
}

// recoverInputs waits for an active publisher only when a transaction exists.
// A store opened after a process exit also discards an interrupted preparation.
func (s *Store) recoverInputs(ctx context.Context, includePreparation bool) error {
	path := s.inputDir()
	if !includePreparation {
		path = filepath.Join(path, "batch")
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("store: inspect pending inputs: %w", err)
	}
	lock, err := s.root.Lock(ctx, "ledger", 30*time.Second)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer func() { _ = lock.Close() }()
	return s.recoverInputsLocked(ctx)
}

// recoverInputsLocked interprets LATEST as the transaction's commit record.
// Rollback and cleanup can both be repeated if recovery is interrupted.
func (s *Store) recoverInputsLocked(ctx context.Context) error {
	tx := s.inputDir()
	if _, err := os.Stat(tx); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect input transaction: %w", err)
	}
	body, _, err := disk.ReadFile(ctx, filepath.Join(tx, "batch"), 128)
	if errors.Is(err, fs.ErrNotExist) {
		// A crash after allocation and before the marker leaves an empty directory.
		// Batch names are reserved under ledger; a published batch has a manifest.
		if err := s.removeEmptyAllocations(ctx); err != nil {
			return err
		}
		return s.clearInputs()
	}
	if err != nil {
		return err
	}
	batch := strings.TrimSpace(string(body))
	if !batchName.MatchString(batch) {
		return errors.New("store: invalid input transaction record")
	}
	_, latest, err := s.committedBatches(ctx, batch)
	if err != nil {
		return err
	}
	hadInput, err := rollbackPlan(tx)
	if err != nil {
		return err
	}
	cache, err := snapshot.Open(filepath.Dir(tx))
	if err != nil {
		return err
	}
	if latest == batch {
		// A durable pointer alone is insufficient evidence for discarding
		// the last backup after an interrupted publication.
		m, err := s.readManifest(ctx, batch)
		if err != nil {
			return fmt.Errorf("store: verify committed manifest: %w", err)
		}
		if err := verifyInstalled(ctx, cache, hadInput, m); err != nil {
			return err
		}
	} else {
		if err := restoreHosts(ctx, cache, tx, hadInput); err != nil {
			return err
		}
		if err := s.root.Remove(s.batchDir + "/" + batch); err != nil {
			return err
		}
	}
	if err := errors.Join(disk.SyncDir(filepath.Join(s.Root(), s.batchDir)), disk.SyncDir(s.Root())); err != nil {
		return err
	}
	return s.clearInputs()
}

// Verify the entire rollback plan before removing a single live generation.
// Each host has either a saved directory or an empty absence marker.
func rollbackPlan(tx string) (map[netip.Addr]bool, error) {
	hadInput := map[netip.Addr]bool{}
	for _, area := range []string{"old", "absent"} {
		entries, err := os.ReadDir(filepath.Join(tx, area))
		if err != nil {
			return nil, fmt.Errorf("enumerate previous inputs: %w", err)
		}
		for _, e := range entries {
			h, err := netip.ParseAddr(e.Name())
			_, duplicate := hadInput[h]
			if err != nil || h.Zone() != "" || h.Unmap().String() != e.Name() || duplicate {
				return nil, errors.New("store: invalid or conflicting pending input host")
			}
			old := area == "old"
			info, err := e.Info()
			if err != nil {
				return nil, fmt.Errorf("inspect pending input: %w", err)
			}
			if old && !info.IsDir() || !old && (!info.Mode().IsRegular() || info.Size() != 0) {
				return nil, errors.New("store: invalid pending input generation")
			}
			hadInput[h] = old
		}
	}
	return hadInput, nil
}

func verifyInstalled(ctx context.Context, cache *snapshot.Store, hosts map[netip.Addr]bool, m ledger.Manifest) error {
	for host := range hosts {
		if c, ok, err := cache.Load(ctx, host); err != nil {
			return fmt.Errorf("store: verify committed input %s: %w", host, err)
		} else if !ok {
			return fmt.Errorf("store: missing committed input %s", host)
		} else if !ledger.MatchesInput(c, m.Inputs[host.String()]) {
			return fmt.Errorf("store: input does not match committed batch for %s", host)
		}
	}
	return nil
}

func restoreHosts(ctx context.Context, cache *snapshot.Store, tx string, hadInput map[netip.Addr]bool) error {
	// Check all previous generations before replacing any live directory.
	for h, old := range hadInput {
		if !old {
			continue
		}
		if _, err := snapshot.ReadDir(ctx, filepath.Join(tx, "old", h.String())); err != nil {
			return fmt.Errorf("store: verify rollback input %s: %w", h, err)
		}
	}
	for h, old := range hadInput {
		live := filepath.Join(cache.Root(), h.String())
		err := withHost(ctx, cache, h, func() error {
			if err := os.RemoveAll(live); err != nil {
				return fmt.Errorf("discard unpublished input: %w", err)
			}
			if old {
				return moveInput(filepath.Join(tx, "old", h.String()), live)
			}
			return disk.SyncDir(cache.Root())
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) removeEmptyAllocations(ctx context.Context) error {
	_, latest, err := s.committedBatches(ctx, "")
	if err != nil {
		return err
	}
	root := filepath.Join(s.Root(), s.batchDir)
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect ledger allocations: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || !batchName.MatchString(e.Name()) || e.Name() <= latest {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("recover ledger allocations: %w", err)
		}
		dir := filepath.Join(root, e.Name())
		children, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("inspect batch allocation: %w", err)
		}
		if len(children) != 0 {
			return errors.New("store: nonempty unpublished batch without a transaction marker")
		}
		if err := os.Remove(dir); err != nil {
			return fmt.Errorf("remove empty allocation: %w", err)
		}
	}
	return disk.SyncDir(root)
}

func (s *Store) clearInputs() error {
	tx := s.inputDir()
	// Remove the marker first, once the rollback or commit is durable.
	// Interrupted cleanup then needs no backup files to finish.
	if err := os.Remove(filepath.Join(tx, "batch")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove completed transaction marker: %w", err)
	}
	if err := disk.SyncDir(tx); err != nil {
		return err
	}
	if err := os.RemoveAll(tx); err != nil {
		return fmt.Errorf("remove completed input transaction: %w", err)
	}
	return disk.SyncDir(filepath.Dir(tx))
}
