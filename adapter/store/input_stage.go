package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// StageInputs creates a private generation for an in-flight collection. The
// writer holds the publication lock only while installing verified generations.
func (s *Store) StageInputs(ctx context.Context) (workflow.InputStage, error) {
	if s.readOnly {
		return nil, os.ErrPermission
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("store: stage raw inputs: %w", err)
	}
	dir, err := os.MkdirTemp(s.Root(), ".collect-inputs-")
	if err != nil {
		return nil, fmt.Errorf("store: stage raw inputs: %w", err)
	}
	return &inputStage{store: s, dir: dir, seen: map[netip.Addr]bool{}}, nil
}

type inputStage struct {
	store *Store
	dir   string
	seen  map[netip.Addr]bool
	hosts []netip.Addr
}

func (s *inputStage) Put(ctx context.Context, raw capture.Capture) error {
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

func (s *inputStage) Publish(ctx context.Context, expected string, m ledger.Manifest, devs []*swtele.Device) (ledger.Manifest, error) {
	return s.store.publish(ctx, expected, m, devs, func(ctx context.Context) error {
		slices.SortFunc(s.hosts, netip.Addr.Compare)
		for _, h := range s.hosts {
			if err := moveInput(filepath.Join(s.dir, h.String()), filepath.Join(s.store.inputDir(), "new", h.String())); err != nil {
				return err
			}
		}
		return s.store.installPrepared(ctx, s.hosts)
	})
}

func (s *inputStage) Close() error {
	if err := os.RemoveAll(s.dir); err != nil {
		return fmt.Errorf("store: remove input stage: %w", err)
	}
	return nil
}
