package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	nstore "github.com/gatework/netops/v2/store"

	"github.com/gatework/swtele/ledger"
)

func writeExternal(ctx context.Context, batch *nstore.Store, m *ledger.Manifest) error {
	if len(m.External) == 0 {
		if m.ExternalDigest != "" || len(m.ExternalSources) != 0 {
			return errors.New("store: external observations missing from publication")
		}
		return nil
	}
	if len(m.External) > deviceLimit {
		return errors.New("store: external observations exceed the batch limit")
	}
	digest := evidence.DigestOf(m.External)
	if m.ExternalDigest != "" && m.ExternalDigest != digest {
		return errors.New("store: external snapshot digest mismatch")
	}
	if _, err := batch.Write(ctx, "external.json", m.External); err != nil {
		return fmt.Errorf("store: stage external observations: %w", err)
	}
	m.External, m.ExternalDigest = nil, digest
	return nil
}

// ReadExternal verifies the observation sidecar of the exact published batch.
// Older batches without a sidecar yield no bytes.
func ReadExternal(ctx context.Context, root string, m ledger.Manifest) ([]byte, error) {
	return CollectionLayout{Root: root}.ReadExternal(ctx, m)
}

// ReadExternal opens a sidecar from this collection's batch namespace.
func (l CollectionLayout) ReadExternal(ctx context.Context, m ledger.Manifest) ([]byte, error) {
	batches, _, err := l.paths()
	if err != nil {
		return nil, err
	}
	if m.ExternalDigest == "" {
		if len(m.ExternalSources) != 0 {
			return nil, errors.New("store: external source versions without a sidecar digest")
		}
		return nil, nil
	}
	if m.Batch == "" || m.Batch != filepath.Base(m.Batch) || strings.HasPrefix(m.Batch, ".") || !m.ExternalDigest.Valid() {
		return nil, errors.New("store: invalid external observation reference")
	}
	st, err := nstore.OpenExisting(l.Root)
	if err != nil {
		return nil, fmt.Errorf("store: open external observations: %w", err)
	}
	body, err := st.Read(ctx, batches+"/"+m.Batch+"/external.json", deviceLimit)
	if err != nil {
		return nil, fmt.Errorf("store: read external observations for %s: %w", m.Batch, err)
	}
	if evidence.DigestOf(body) != m.ExternalDigest {
		return nil, fmt.Errorf("store: external snapshot digest mismatch for %s", m.Batch)
	}
	return body, nil
}
