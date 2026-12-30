package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/priority"
)

// Apply reserves notifications and records all outcomes in one writer
// transaction. Shadow runs read state but cannot consume a live batch.
func (a Alerts) Apply(ctx context.Context, r alert.Round) ([]alert.Record, error) {
	if err := r.Policy.Validate(); err != nil {
		return nil, err
	}
	if r.Notify && r.TrackOnly {
		return nil, fmt.Errorf("%w: ambiguous alert mode", alert.ErrInvalid)
	}
	if !r.Notify && !r.TrackOnly {
		view, err := a.Snapshot(ctx)
		if err != nil {
			return nil, err
		}
		return alert.Evaluate(view, r), nil
	}
	if r.Batch == "" || r.At.IsZero() {
		return nil, fmt.Errorf("%w: alert round needs a batch and time", alert.ErrInvalid)
	}
	routes := make(map[string]bool, len(r.Routes))
	for _, name := range r.Routes {
		if name == "" || routes[name] {
			return nil, fmt.Errorf("%w: expected unique route names", alert.ErrInvalid)
		}
		routes[name] = true
	}
	if len(r.Routes) == 0 {
		r.Routes = []string{""}
	}
	if r.PublishedAt.IsZero() {
		r.PublishedAt = r.At
	}
	for _, x := range r.Issues {
		if x.Key == "" || x.Rule == "" || !x.Priority.Valid() || !x.Severity.Valid() || x.ObservedAt.IsZero() {
			return nil, fmt.Errorf("%w: incomplete alert observation", alert.ErrInvalid)
		}
	}
	var result []alert.Record
	err := a.write(ctx, func(tx *sql.Tx) error {
		rows, err := applyAlerts(ctx, tx, r)
		result = rows
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func applyAlerts(ctx context.Context, tx *sql.Tx, round alert.Round) ([]alert.Record, error) {
	var seen bool
	var latest sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alert_round WHERE batch=? AND passive=?),
 (SELECT max(published) FROM alert_round WHERE passive=?)`, round.Batch, round.TrackOnly, round.TrackOnly).Scan(&seen, &latest); err != nil {
		return nil, storageError("inspect alert round", err)
	}
	if seen {
		return replayAlerts(ctx, tx, round)
	}
	// An earlier publication arriving late has no authority to reopen or
	// clear an incident. Historical readers use Evaluate directly.
	if latest.Valid && round.PublishedAt.UnixNano() < latest.Int64 {
		return nil, fmt.Errorf("%w: alert publication out of order", alert.ErrInvalid)
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO alert_round VALUES(?,?,?,?)", round.Batch, round.At.UnixNano(), round.PublishedAt.UnixNano(), round.TrackOnly)
	if err != nil {
		return nil, storageError("write alert round", err)
	}
	view, err := alertSnapshot(ctx, tx, round.TrackOnly)
	if err != nil {
		return nil, err
	}
	result := alert.Evaluate(view, round)
	for _, rec := range result {
		if err := ctx.Err(); err != nil {
			return nil, storageError("apply alert", err)
		}
		if err := saveAlert(ctx, tx, round, rec, view); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func saveAlert(ctx context.Context, tx *sql.Tx, round alert.Round, rec alert.Record, view alert.Snapshot) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return storageError("encode alert decision", err)
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO alert_observation VALUES(?,?,?,?)", round.Batch, rec.Key, raw, round.TrackOnly)
	if err != nil {
		return storageError("write alert decision", err)
	}
	if rec.Rule == string(priority.LinkDown) && rec.State != alert.Resolved {
		_, err = tx.ExecContext(ctx, "INSERT INTO alert_link_proof VALUES(?,?,?,?)", round.Batch, rec.Key, round.TrackOnly, []byte(rec.Proof))
		if err != nil {
			return storageError("preserve link comparison proof", err)
		}
	}
	// Delayed observations stay visible after expiry. Audit the window that
	// blocked their delivery without marking the current issue as silenced.
	silenceID := rec.SilenceID
	if silenceID == "" && rec.PendingFresh && rec.State != alert.Resolved {
		silenceID = rec.MutedDuring(view.Silences, rec.LastSeen, round.At)
	}
	if silenceID != "" {
		if err := recordSilenceHit(ctx, tx, silenceID, round.Batch, rec.Key, round.TrackOnly, round.At); err != nil {
			return err
		}
	}
	if rec.State == alert.Resolved {
		_, err = tx.ExecContext(ctx, "DELETE FROM alert_active WHERE key=? AND passive=?", rec.Key, round.TrackOnly)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO alert_active VALUES(?,?,?,?) ON CONFLICT(key,passive)
DO UPDATE SET decision=excluded.decision,proof=excluded.proof`, rec.Key, raw, []byte(rec.Proof), round.TrackOnly)
	}
	if err != nil {
		return storageError("advance alert", err)
	}
	if round.TrackOnly {
		return nil
	}
	return reserveAlert(ctx, tx, round, rec, view.Active[rec.Key].Priority)
}

func reserveAlert(ctx context.Context, tx *sql.Tx, round alert.Round, rec alert.Record, previous priority.Level) error {
	if rec.Disposition == alert.Repeat {
		// Preserve retries unless the original priority is now overstated.
		// A confirmed P0 → P1 downgrade replaces only outstanding attempts.
		// Lower priorities remain subject to normal digest and grouping rules.
		if previous >= rec.Priority {
			return nil
		}
		if rec.Priority == priority.P1 && !rec.PendingFresh {
			_, err := tx.ExecContext(ctx, `INSERT INTO alert_outbox(id,route,batch,key,priority)
 SELECT ?,route,?,key,? FROM alert_outbox WHERE key=? AND status='pending'`,
				alertMessageID(round.Batch, rec.Key), round.Batch, rec.Priority, rec.Key)
			if err != nil {
				return storageError("replace downgraded notification", err)
			}
		}
	}
	_, err := tx.ExecContext(ctx, "UPDATE alert_outbox SET status='superseded' WHERE key=? AND status='pending' AND batch<>?", rec.Key, round.Batch)
	if err != nil {
		return storageError("retire pending alert", err)
	}
	if rec.Disposition != alert.Notify && rec.Disposition != alert.Digest {
		return nil
	}
	id := alertMessageID(round.Batch, rec.Key)
	for _, route := range round.Routes {
		_, err = tx.ExecContext(ctx, "INSERT INTO alert_outbox(id,route,batch,key,priority) VALUES(?,?,?,?,?)", id, route, round.Batch, rec.Key, rec.Priority)
		if err != nil {
			return storageError("reserve alert", err)
		}
	}
	return nil
}

func alertMessageID(batch, key string) string {
	return string(evidence.NewHasher("swtele/alert/v1").String("batch", batch).String("key", key).Sum())
}

func replayAlerts(ctx context.Context, tx *sql.Tx, round alert.Round) ([]alert.Record, error) {
	var records []alert.Record
	err := eachAlertRow(ctx, tx, func(row *sql.Rows) error {
		var data []byte
		var rec alert.Record
		if err := row.Scan(&data); err != nil {
			return storageError("scan alert decision", err)
		}
		if err := json.Unmarshal(data, &rec); err != nil {
			return storageError("replay alert decision", err)
		}
		records = append(records, rec)
		return nil
	}, "SELECT decision FROM alert_observation WHERE batch=? AND passive=? ORDER BY rowid", round.Batch, round.TrackOnly)
	return records, err
}
