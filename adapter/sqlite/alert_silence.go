package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/gatework/swtele/alert"
)

// Add records an immutable, bounded silence request. Cancellation is separate.
func (a Alerts) Add(ctx context.Context, s alert.Silence) (alert.Silence, error) {
	if err := s.Validate(); err != nil {
		return alert.Silence{}, err
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	if !s.CanceledAt.IsZero() || s.CanceledBy != "" || s.CancelReason != "" || s.Hits != 0 || !s.CreatedAt.Before(s.End) {
		return alert.Silence{}, fmt.Errorf("%w: invalid initial silence state", alert.ErrInvalid)
	}
	s.ID = rand.Text()
	body, err := json.Marshal(s)
	if err != nil {
		return alert.Silence{}, storageError("encode silence", err)
	}
	err = a.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO alert_silence(id,request) VALUES(?,?)", s.ID, body)
		return storageError("create silence", err)
	})
	if err != nil {
		return alert.Silence{}, err
	}
	return s, nil
}

// Cancel preserves the original request and the first cancellation record.
func (a Alerts) Cancel(ctx context.Context, id, actor, reason string, at time.Time) error {
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" || id == "" || at.IsZero() {
		return fmt.Errorf("%w: missing cancellation metadata", alert.ErrInvalid)
	}
	return a.write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO alert_cancel(id,actor,reason,at)
 SELECT id,?,?,? FROM alert_silence WHERE id=?`, actor, reason, at.UnixNano(), id)
		if err != nil {
			return storageError("cancel silence", err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return storageError("count cancellations", err)
		}
		if n != 1 {
			return alert.ErrNotFound
		}
		return nil
	})
}

// Hits lists the original suppression decisions even after expiry or cancellation.
func (a Alerts) Hits(ctx context.Context, id string) ([]alert.Hit, error) {
	const query = `SELECT batch,key,at,passive FROM alert_hit WHERE silence=? ORDER BY at DESC,batch,key`
	var hits []alert.Hit
	err := a.read(ctx, "alert_hit", func(db *sql.DB) error {
		hits = nil
		return eachAlertRow(ctx, db, func(row *sql.Rows) error {
			var h alert.Hit
			var at int64
			if err := row.Scan(&h.Batch, &h.Key, &at, &h.Passive); err != nil {
				return storageError("scan silence hit", err)
			}
			h.At = time.Unix(0, at).UTC()
			hits = append(hits, h)
			return nil
		}, query, id)
	})
	if err != nil {
		return nil, err
	}
	return hits, nil
}

// A replay, shadow transition, or retry on another route must not count the
// same incident and batch twice against a maintenance window.
func recordSilenceHit(ctx context.Context, tx *sql.Tx, id, batch, key string, passive bool, at time.Time) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO alert_hit VALUES(?,?,?,?,?) ON CONFLICT(silence,batch,key) DO NOTHING", id, batch, key, passive, at.UnixNano())
	return storageError("record silence hit", err)
}
