package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
)

// PruneArchived retains the latest publication and never unlinks an unindexed batch,
// including a concurrent publication that appeared after the backfill scan.
func (s *Store) PruneArchived(ctx context.Context, keep int, preview bool, indexed map[string]bool) (int, error) {
	if keep <= 0 || (s.root == nil && preview) {
		return 0, nil
	}
	if s.readOnly && !preview {
		return 0, fs.ErrPermission
	}
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	all, err := s.batches()
	if err != nil {
		return 0, err
	}
	latest, err := s.readLatest(ctx)
	if err != nil && !errors.Is(err, ErrNoBatch) {
		return 0, err
	}
	var expired []string
	for _, id := range all {
		if len(all)-len(expired) <= keep {
			break
		}
		if id == latest {
			continue
		}
		if !indexed[id] {
			return 0, fmt.Errorf("store: batch %s has not been archived; retry prune", id)
		}
		expired = append(expired, id)
	}
	if !preview {
		for i, id := range expired {
			if err := s.root.Remove("ledger/" + id); err != nil {
				return i, fmt.Errorf("store: %w", err)
			}
		}
	}
	return len(expired), nil
}
