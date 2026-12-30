package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gatework/swtele/alert"
)

// Alerts keeps one environment's alert lifecycle alongside its existing
// observations. Reading an untouched environment never opens a writer.
type Alerts struct {
	Root string
}

var _ alert.Store = Alerts{}

const alertSchema = `
CREATE TABLE IF NOT EXISTS alert_round (
 batch TEXT NOT NULL, decided INTEGER NOT NULL, published INTEGER NOT NULL,
 passive INTEGER NOT NULL, PRIMARY KEY(batch,passive)
);
CREATE INDEX IF NOT EXISTS alert_publication ON alert_round(passive,published);
CREATE TABLE IF NOT EXISTS alert_active (
 key TEXT NOT NULL, decision BLOB NOT NULL, proof BLOB, passive INTEGER NOT NULL, PRIMARY KEY(key,passive)
);
CREATE TABLE IF NOT EXISTS alert_silence (
 id TEXT PRIMARY KEY, request BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_cancel (
 id TEXT PRIMARY KEY REFERENCES alert_silence, actor TEXT NOT NULL, reason TEXT NOT NULL, at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_observation (
 batch TEXT NOT NULL, key TEXT NOT NULL, decision BLOB NOT NULL,
 passive INTEGER NOT NULL, PRIMARY KEY(batch,key,passive),
 FOREIGN KEY(batch,passive) REFERENCES alert_round
);
CREATE TABLE IF NOT EXISTS alert_link_proof (
 batch TEXT NOT NULL, key TEXT NOT NULL, passive INTEGER NOT NULL, proof BLOB,
 PRIMARY KEY(batch,passive,key),
 FOREIGN KEY(batch,key,passive) REFERENCES alert_observation
);
CREATE TABLE IF NOT EXISTS alert_hit (
 silence TEXT NOT NULL REFERENCES alert_silence, batch TEXT NOT NULL, key TEXT NOT NULL,
 passive INTEGER NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(silence,batch,key),
 FOREIGN KEY(batch,key,passive) REFERENCES alert_observation
);
CREATE TABLE IF NOT EXISTS alert_outbox (
 id TEXT NOT NULL, route TEXT NOT NULL, batch TEXT NOT NULL, key TEXT NOT NULL, priority TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending', lease TEXT NOT NULL DEFAULT '', until INTEGER NOT NULL DEFAULT 0,
 attempts INTEGER NOT NULL DEFAULT 0, passive INTEGER NOT NULL DEFAULT 0 CHECK(passive=0),
 PRIMARY KEY(id,route),
 FOREIGN KEY(batch,key,passive) REFERENCES alert_observation
);
CREATE INDEX IF NOT EXISTS alert_waiting ON alert_outbox(priority,until) WHERE status='pending';
CREATE INDEX IF NOT EXISTS alert_cancel_queue ON alert_outbox(key) WHERE status='pending';
`

// Snapshot reads a coherent generation of active issues and the silence audit.
func (a Alerts) Snapshot(ctx context.Context) (alert.Snapshot, error) {
	return a.snapshot(ctx, false)
}

// Passive reads the separate exercise state for legacy and shadow consumers.
func (a Alerts) Passive(ctx context.Context) (alert.Snapshot, error) {
	return a.snapshot(ctx, true)
}

// ObservedLinks reads only unresolved link observations in the specified
// batch. Today's active state cannot establish the state of a previous link.
func (a Alerts) ObservedLinks(ctx context.Context, batch string, passive bool) (map[string]alert.Record, error) {
	const query = `SELECT o.decision,l.proof FROM alert_link_proof l
 JOIN alert_observation o USING(batch,key,passive) WHERE l.batch=? AND l.passive=?`
	var result map[string]alert.Record
	err := a.read(ctx, "alert_link_proof", func(db *sql.DB) error {
		records, err := readAlertRecords(ctx, db, query, batch, passive)
		result = records
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (a Alerts) snapshot(ctx context.Context, passive bool) (alert.Snapshot, error) {
	var result alert.Snapshot
	err := a.read(ctx, "alert_active", func(db *sql.DB) error {
		view, err := alertSnapshot(ctx, db, passive)
		result = view
		return err
	})
	if err != nil {
		return alert.Snapshot{}, err
	}
	return result, nil
}

func (a Alerts) read(ctx context.Context, table string, query func(*sql.DB) error) error {
	if a.Root == "" {
		return storageError("read empty alert store", ctx.Err())
	}
	return Read(ctx, a.Root, func(db *sql.DB) error {
		var exists bool
		err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", table).Scan(&exists)
		if err != nil || !exists {
			return storageError("inspect alert tables", err)
		}
		return query(db)
	})
}

func (a Alerts) write(ctx context.Context, work func(*sql.Tx) error) (err error) {
	if strings.TrimSpace(a.Root) == "" {
		return fmt.Errorf("%w: alerts require an environment", alert.ErrInvalid)
	}
	db, err := OpenWriter(ctx, a.Root)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return storageError("begin alert transaction", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, alertSchema); err != nil {
		return storageError("install alert schema", err)
	}
	if err = work(tx); err != nil {
		return err
	}
	return storageError("commit alert transaction", tx.Commit())
}

func eachAlertRow(ctx context.Context, db querier, visit func(*sql.Rows) error, query string, args ...any) (err error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return storageError("read alert rows", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		if err := visit(rows); err != nil {
			return storageError("decode alert row", err)
		}
	}
	return storageError("read alert rows", rows.Err())
}

func alertSnapshot(ctx context.Context, db querier, passive bool) (alert.Snapshot, error) {
	active, err := readAlertRecords(ctx, db, "SELECT decision,proof FROM alert_active WHERE passive=?", passive)
	if err != nil {
		return alert.Snapshot{}, err
	}
	silences, err := alertSilences(ctx, db)
	return alert.Snapshot{Active: active, Silences: silences}, err
}

func readAlertRecords(ctx context.Context, db querier, query string, args ...any) (map[string]alert.Record, error) {
	records := make(map[string]alert.Record)
	err := eachAlertRow(ctx, db, func(row *sql.Rows) error {
		var r alert.Record
		var raw, proof []byte
		if err := row.Scan(&raw, &proof); err != nil {
			return storageError("scan alert record", err)
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return storageError("decode alert record", err)
		}
		r.Proof = proof
		records[r.Key] = r
		return nil
	}, query, args...)
	return records, err
}

func alertSilences(ctx context.Context, db querier) ([]alert.Silence, error) {
	const query = `SELECT s.request,c.at,c.actor,c.reason,
 (SELECT count(*) FROM alert_hit h WHERE h.silence=s.id)
 FROM alert_silence s LEFT JOIN alert_cancel c ON s.id=c.id ORDER BY s.rowid DESC`
	var result []alert.Silence
	err := eachAlertRow(ctx, db, func(row *sql.Rows) error {
		var s alert.Silence
		var raw []byte
		var at sql.NullInt64
		var who, why sql.NullString
		var count int
		if err := row.Scan(&raw, &at, &who, &why, &count); err != nil {
			return storageError("scan silence", err)
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return storageError("decode silence", err)
		}
		if at.Valid {
			s.CanceledAt = time.Unix(0, at.Int64).UTC()
			s.CanceledBy, s.CancelReason = who.String, why.String
		}
		s.Hits = count
		result = append(result, s)
		return nil
	}, query)
	return result, err
}
