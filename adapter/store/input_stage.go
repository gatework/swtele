package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/gofrs/flock"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

const (
	stagePrefix = ".collect-inputs-"
	stageMarker = ".swtele-stage-v1"
	stageLock   = "input-stages"
)

// StageInputs reclaims abandoned generations before starting a collection.
// The short directory lock covers creation, inspection and removal. A separate
// lease stays with each collector, independent of the ledger publication lock.
func (s *Store) StageInputs(ctx context.Context) (*InputStage, error) {
	if s.readOnly {
		return nil, os.ErrPermission
	}
	guard, err := s.root.Lock(ctx, stageLock, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("store: stage raw inputs: %w", err)
	}
	defer guard.Close()
	parent, err := os.OpenRoot(s.Root())
	if err != nil {
		return nil, fmt.Errorf("store: open staging area: %w", err)
	}
	defer parent.Close()
	if err := cleanInputStages(ctx, parent); err != nil {
		return nil, fmt.Errorf("store: clean input stages: %w", err)
	}
	dir, err := os.MkdirTemp(s.Root(), stagePrefix)
	if err != nil {
		return nil, fmt.Errorf("store: stage raw inputs: %w", err)
	}
	stage := &InputStage{store: s, dir: dir, seen: map[netip.Addr]bool{}}
	if err := stage.claim(ctx, parent); err != nil {
		// No input has been accepted. Do not recursively remove a stage
		// whose lease could not be acquired.
		_ = parent.Remove(filepath.Base(dir))
		return nil, fmt.Errorf("store: claim input stage: %w", err)
	}
	return stage, nil
}

// InputStage holds a single collection’s private raw inputs. Close it after publication or cancellation.
type InputStage struct {
	mu    sync.Mutex
	lease *flock.Flock
	owner os.FileInfo

	store *Store
	dir   string
	seen  map[netip.Addr]bool
	hosts []netip.Addr
}

// Put stages one host exactly once.
func (s *InputStage) Put(ctx context.Context, raw capture.Capture) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease == nil {
		return os.ErrClosed
	}
	h := raw.Host.Unmap()
	if !h.IsValid() || !filepath.IsLocal(h.String()) || filepath.Base(h.String()) != h.String() || s.seen[h] {
		return errors.New("store: invalid or repeated staged input")
	}
	if err := snapshot.WriteDir(ctx, filepath.Join(s.dir, h.String()), raw); err != nil {
		return err
	}
	s.seen[h] = true
	s.hosts = append(s.hosts, h)
	return nil
}

// Publish installs the staged inputs with the verified batch.
func (s *InputStage) Publish(ctx context.Context, expected string, m ledger.Manifest, devs []*swtele.Device) (ledger.Manifest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease == nil {
		return ledger.Manifest{}, os.ErrClosed
	}
	return s.store.publish(ctx, expected, m, devs, func(ctx context.Context) error {
		slices.SortFunc(s.hosts, netip.Addr.Compare)
		if err := s.prepare(ctx); err != nil {
			return err
		}
		return s.store.installPrepared(ctx, s.hosts)
	})
}

// Close discards the private staging directory.
func (s *InputStage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease == nil {
		return nil
	}
	lease := s.lease
	s.lease = nil
	guard, err := s.store.root.Lock(context.Background(), stageLock, 30*time.Second)
	if err != nil {
		return fmt.Errorf("store: release input stage: %w", errors.Join(err, lease.Close()))
	}
	defer guard.Close()
	parent, err := os.OpenRoot(s.store.Root())
	if err != nil {
		return fmt.Errorf("store: open staging area: %w", errors.Join(err, lease.Close()))
	}
	defer parent.Close()
	if err := releaseStage(context.Background(), parent, s.owner, lease); err != nil {
		return fmt.Errorf("store: remove input stage: %w", err)
	}
	return nil
}

// Both directories are private. During preparation recovery discards new
// without touching live inputs. Sync both directories once before installing
// any host. Installation and rollback still sync every individual move.
func (s *InputStage) prepare(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare input generation: %w", err)
	}
	if len(s.hosts) == 0 {
		return nil
	}
	next := filepath.Join(s.store.inputDir(), "new")
	for _, h := range s.hosts {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("prepare input generation: %w", err)
		}
		name := h.String()
		if err := os.Rename(filepath.Join(s.dir, name), filepath.Join(next, name)); err != nil {
			return fmt.Errorf("prepare input generation: %w", err)
		}
	}
	return errors.Join(disk.SyncDir(next), disk.SyncDir(s.dir), ctx.Err())
}

func (s *InputStage) claim(ctx context.Context, parent *os.Root) error {
	info, err := parent.Lstat(filepath.Base(s.dir))
	if err != nil {
		return fmt.Errorf("inspect new input stage: %w", err)
	}
	if !info.IsDir() {
		return errStageChanged
	}
	path := filepath.Join(s.dir, stageMarker)
	if _, err := disk.WriteFile(ctx, path, []byte(info.Name())); err != nil {
		return err
	}
	lease := flock.New(path, flock.SetFlag(os.O_RDWR))
	ok, err := lease.TryLock()
	if err != nil {
		return fmt.Errorf("lock new input stage: %w", err)
	}
	if !ok {
		return errors.New("new input stage already in use")
	}
	s.lease, s.owner = lease, info
	return nil
}
