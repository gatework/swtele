package store

import (
	"context"
	"fmt"
	"io/fs"

	"github.com/gatework/netops/v2/evidence"
)

// PruneArchived retains the latest publication and never unlinks an unindexed batch,
// including a concurrent publication that appeared after the backfill scan.
func (s *Store) PruneArchived(ctx context.Context, keep int, preview bool, indexed map[string]evidence.Digest) (int, error) {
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
	all, latest, err := s.committedBatches(ctx, "", allBatches)
	if err != nil {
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
		if !indexed[id].Valid() {
			return 0, fmt.Errorf("store: batch %s has not been archived; retry prune", id)
		}
		// The archive scan ran before acquiring this lock. Match the file
		// being unlinked to its checkpoint, including after detail expiry.
		body, err := s.root.Read(ctx, s.batchDir+"/"+id+"/manifest.json", manifestLimit)
		if err != nil {
			return 0, fmt.Errorf("store: verify batch %s before pruning: %w", id, err)
		}
		if evidence.DigestOf(body) != indexed[id] {
			return 0, fmt.Errorf("store: batch %s differs from its archive", id)
		}
		expired = append(expired, id)
	}
	if !preview {
		for i, id := range expired {
			if err := s.root.Remove(s.batchDir + "/" + id); err != nil {
				return i, fmt.Errorf("store: %w", err)
			}
		}
	}
	return len(expired), nil
}
