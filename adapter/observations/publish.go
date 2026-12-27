package observations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele/overlay"
)

// SaveBatchSources atomically binds the entire sidecar to a ledger batch.
// Identical versions can be retried, including after an older partial projection.
func SaveBatchSources(ctx context.Context, db *sql.DB, batch string, publishedAt time.Time, sources []overlay.Snapshot) error {
	if batch == "" || publishedAt.IsZero() || len(sources) == 0 {
		return errors.New("observations: invalid batch publication")
	}
	refs, err := SourceDigests(sources)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("observations: begin source publication: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, s := range sources {
		if err := bindSource(ctx, tx, batch, publishedAt, s, refs[s.Origin]); err != nil {
			return err
		}
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM observation_publications WHERE batch=?", batch).Scan(&count); err != nil {
		return fmt.Errorf("observations: check batch source count: %w", err)
	}
	if count != len(sources) {
		return errors.New("observations: batch contains a source outside its manifest")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("observations: commit source publication: %w", err)
	}
	return nil
}

func bindSource(ctx context.Context, tx *sql.Tx, batch string, at time.Time, s overlay.Snapshot, digest evidence.Digest) error {
	var observed any
	if !s.At.IsZero() {
		observed = s.At.UnixNano()
	}
	row := tx.QueryRowContext(ctx, `INSERT INTO observation_snapshots(kind,origin,observed_ns,digest) VALUES(?,?,?,?)
		ON CONFLICT(kind,origin,digest) DO NOTHING RETURNING id`, s.Kind, s.Origin, observed, digest)
	var id int64
	switch err := row.Scan(&id); {
	case errors.Is(err, sql.ErrNoRows):
		if err := tx.QueryRowContext(ctx, "SELECT id FROM observation_snapshots WHERE kind=? AND origin=? AND digest=?", s.Kind, s.Origin, digest).Scan(&id); err != nil {
			return fmt.Errorf("observations: read snapshot id: %w", err)
		}
	case err != nil:
		return fmt.Errorf("observations: create snapshot: %w", err)
	default:
		if err := writeFacts(ctx, tx, id, s); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO observation_publications(kind,origin,batch,published_ns,snapshot_id) VALUES(?,?,?,?,?)
		ON CONFLICT(batch,kind,origin) DO UPDATE SET snapshot_id=excluded.snapshot_id
		WHERE observation_publications.snapshot_id=excluded.snapshot_id AND observation_publications.published_ns=excluded.published_ns`, s.Kind, s.Origin, batch, at.UnixNano(), id)
	if err != nil {
		return fmt.Errorf("observations: bind source: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("observations: check source binding: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("observations: conflicting version for %s in batch %s", s.Origin, batch)
	}
	return nil
}
