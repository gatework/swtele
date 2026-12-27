package observations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

// SourceDigests computes the same digest used by SaveBatch for each named source.
func SourceDigests(sources []overlay.Snapshot) (map[string]evidence.Digest, error) {
	refs := make(map[string]evidence.Digest, len(sources))
	for _, s := range sources {
		if s.Origin == "" || refs[s.Origin] != "" || s.Kind != overlay.Fabric && s.Kind != overlay.Wireless {
			return nil, fmt.Errorf("observations: invalid or duplicate source %q", s.Origin)
		}
		h := sha256.New()
		if err := json.NewEncoder(h).Encode(s); err != nil {
			return nil, fmt.Errorf("observations: encode source digest: %w", err)
		}
		refs[s.Origin] = evidence.Digest(hex.EncodeToString(h.Sum(nil)))
	}
	return refs, nil
}

// Projected reports whether the indexed publications match the manifest's
// complete source set. A legacy manifest can be verified by its aggregate digest.
func Projected(ctx context.Context, db *sql.DB, m ledger.Manifest) (bool, error) {
	if m.Batch == "" || !m.ExternalDigest.Valid() {
		return false, nil
	}
	var ready bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('observation_publications') WHERE name='batch')").Scan(&ready); err != nil {
		return false, fmt.Errorf("observations: inspect publication schema: %w", err)
	}
	if !ready {
		return false, nil
	}
	if len(m.ExternalSources) == 0 {
		return legacyProjection(ctx, db, m)
	}
	rows, err := db.QueryContext(ctx, `SELECT p.origin, s.digest, p.published_ns FROM observation_publications p
		JOIN observation_snapshots s ON s.id=p.snapshot_id WHERE p.batch=?`, m.Batch)
	if err != nil {
		return false, fmt.Errorf("observations: check source versions: %w", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var origin string
		var digest evidence.Digest
		var at int64
		if err := rows.Scan(&origin, &digest, &at); err != nil {
			return false, fmt.Errorf("observations: read source version: %w", err)
		}
		if want, ok := m.ExternalSources[origin]; !ok || want != digest || at != m.At.UnixNano() {
			return false, nil
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("observations: read source versions: %w", err)
	}
	return n == len(m.ExternalSources), nil
}

// Legacy writers inserted sources in sidecar order. Use that order to verify
// the original aggregate digest after the file ledger has rotated.
func legacyProjection(ctx context.Context, db *sql.DB, m ledger.Manifest) (bool, error) {
	sources, err := Batch(ctx, db, m.Batch)
	if err != nil || len(sources) == 0 {
		return false, err
	}
	byName := make(map[string]*overlay.Snapshot, len(sources))
	for i := range sources {
		byName[sources[i].Origin] = &sources[i]
	}
	rows, err := db.QueryContext(ctx, "SELECT origin, published_ns FROM observation_publications WHERE batch=? ORDER BY rowid", m.Batch)
	if err != nil {
		return false, fmt.Errorf("observations: read legacy source order: %w", err)
	}
	defer rows.Close()
	ordered := make([]*overlay.Snapshot, 0, len(sources))
	for rows.Next() {
		var origin string
		var ns int64
		if err := rows.Scan(&origin, &ns); err != nil {
			return false, fmt.Errorf("observations: read legacy publication: %w", err)
		}
		if byName[origin] == nil || ns != m.At.UnixNano() {
			return false, nil
		}
		ordered = append(ordered, byName[origin])
		delete(byName, origin)
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("observations: read legacy publications: %w", err)
	}
	body, err := json.Marshal(ordered)
	if err != nil {
		return false, fmt.Errorf("observations: verify legacy batch: %w", err)
	}
	return len(byName) == 0 && evidence.DigestOf(body) == m.ExternalDigest, nil
}
