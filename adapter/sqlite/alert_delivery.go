package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/gatework/swtele/alert"
)

// Claim leases a bounded, priority-ordered page. A crashed consumer may lose
// its lease but a retry presents the same ID for receiver-side deduplication.
func (a Alerts) Claim(ctx context.Context, now time.Time, limit int) ([]alert.Delivery, error) {
	return a.ClaimExcept(ctx, now, limit, nil)
}

// ClaimExcept skips routes that already failed in this delivery cycle. Apply
// the filter before LIMIT so even a full page of retries cannot block other
// routes. The excluded messages stay pending for the next cycle.
func (a Alerts) ClaimExcept(ctx context.Context, now time.Time, limit int, excluded []string) ([]alert.Delivery, error) {
	if now.IsZero() || limit < 1 {
		return nil, fmt.Errorf("%w: invalid delivery lease", alert.ErrInvalid)
	}
	if excluded == nil {
		excluded = []string{}
	}
	skip, err := json.Marshal(excluded)
	if err != nil {
		return nil, storageError("encode excluded alert routes", err)
	}
	var result []alert.Delivery
	err = a.write(ctx, func(tx *sql.Tx) error {
		mutes, err := alertSilences(ctx, tx)
		if err != nil {
			return err
		}
		for len(result) < limit {
			candidates, err := waiting(ctx, tx, now, limit-len(result), string(skip))
			if err != nil || len(candidates) == 0 {
				return err
			}
			for _, delivery := range candidates {
				if id := delivery.MutedDuring(mutes, delivery.At, now); id != "" {
					if err := mutePending(ctx, tx, delivery, id, now); err != nil {
						return err
					}
					continue
				}
				delivery.Token = rand.Text()
				_, err := tx.ExecContext(ctx, `UPDATE alert_outbox SET lease=?,until=?,attempts=attempts+1 WHERE id=? AND route=?`, delivery.Token, now.Add(5*time.Minute).UnixNano(), delivery.ID, delivery.Route)
				if err != nil {
					return storageError("lease notification", err)
				}
				result = append(result, delivery)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Finish acknowledges delivery or immediately releases the lease for retry.
// Compare the lease, never just the ID: a slow sender may have been replaced.
func (a Alerts) Finish(ctx context.Context, deliveries []alert.Delivery, success bool) error {
	if len(deliveries) == 0 {
		return nil
	}
	status := "pending"
	if success {
		status = "sent"
	}
	return a.write(ctx, func(tx *sql.Tx) error {
		for _, d := range deliveries {
			if d.ID == "" || d.Token == "" {
				return fmt.Errorf("%w: missing delivery token", alert.ErrInvalid)
			}
			_, err := tx.ExecContext(ctx, `UPDATE alert_outbox SET status=?,lease='',until=0
 WHERE id=? AND route=? AND status='pending' AND lease=?`, status, d.ID, d.Route, d.Token)
			if err != nil {
				return storageError("acknowledge notification", err)
			}
		}
		return nil
	})
}

func waiting(ctx context.Context, tx *sql.Tx, now time.Time, limit int, excluded string) ([]alert.Delivery, error) {
	const query = `SELECT q.id,q.route,q.batch,r.decided,o.decision FROM alert_outbox q
 JOIN alert_observation o ON o.batch=q.batch AND o.key=q.key AND o.passive=0
 JOIN alert_round r ON r.batch=q.batch AND r.passive=0
 WHERE q.status='pending' AND q.until<=? AND q.route NOT IN (SELECT value FROM json_each(?))
 ORDER BY q.priority,q.rowid LIMIT ?`
	var pending []alert.Delivery
	err := eachAlertRow(ctx, tx, func(row *sql.Rows) error {
		var d alert.Delivery
		var at int64
		var raw []byte
		if err := row.Scan(&d.ID, &d.Route, &d.Batch, &at, &raw); err != nil {
			return storageError("scan notification", err)
		}
		if err := json.Unmarshal(raw, &d.Record); err != nil {
			return storageError("decode notification", err)
		}
		d.At = time.Unix(0, at).UTC()
		pending = append(pending, d)
		return nil
	}, query, now.UnixNano(), excluded, limit)
	return pending, err
}

// A silence may have started after the decision but before delivery. Do
// not flush that old message on expiry. Wait for a fresh measurement.
func mutePending(ctx context.Context, tx *sql.Tx, d alert.Delivery, id string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE alert_outbox SET status='silenced',lease='',until=0 WHERE id=? AND route=?`, d.ID, d.Route)
	if err != nil {
		return storageError("mute notification", err)
	}
	if err := recordSilenceHit(ctx, tx, id, d.Batch, d.Key, false, now); err != nil {
		return err
	}
	if d.State == alert.Resolved {
		return nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE alert_active SET decision=json_set(CAST(decision AS TEXT),
 '$.pending_fresh',json('true'),'$.silence_id',?,'$.disposition',?) WHERE key=? AND passive=0`, id, alert.Silenced, d.Key)
	return storageError("await post-maintenance observation", err)
}
