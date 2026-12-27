package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

const assetSchema = `
CREATE TABLE IF NOT EXISTS asset_batch(batch TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS asset_observation(
 batch TEXT NOT NULL REFERENCES asset_batch, host TEXT NOT NULL, payload BLOB NOT NULL,
 PRIMARY KEY(batch,host)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS asset_time ON asset_batch(at,batch);`

// recordAssetRows also serves backfills in the transaction that stores their detailed models.
func recordAssetRows(ctx context.Context, tx *sql.Tx, m ledger.Manifest, devs []*swtele.Device) error {
	return saveAssetRows(ctx, tx, m.Batch, m.At.UnixNano(), ledger.AssetHistoryRows(m, devs, device.Selector{}))
}

func saveAssetRows(ctx context.Context, tx *sql.Tx, batch string, at int64, rows []ledger.AssetObservation) error {
	if _, err := tx.ExecContext(ctx, assetSchema); err != nil {
		return fmt.Errorf("sqlite: record assets: %w", err)
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO asset_batch(batch,at) VALUES(?,?) ON CONFLICT DO NOTHING", batch, at)
	if err != nil {
		return fmt.Errorf("sqlite: record assets: %w", err)
	}
	count, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: count inserted batch: %w", err)
	}
	if count == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO asset_observation(batch,host,payload) VALUES(?,?,?)")
	if err != nil {
		return fmt.Errorf("sqlite: record assets: %w", err)
	}
	defer stmt.Close()
	for _, row := range rows {
		payload, err := json.Marshal(row)
		if err != nil {
			return fmt.Errorf("sqlite: record assets: %w", err)
		}
		if _, err = stmt.ExecContext(ctx, batch, row.Device.Mgmt.String(), payload); err != nil {
			return fmt.Errorf("sqlite: record assets: %w", err)
		}
	}
	return nil
}

// Preserve compact asset observations from detailed legacy databases before their first rotation.
func preserveExpiringAssets(ctx context.Context, tx *sql.Tx, cutoff int64) error {
	if _, err := tx.ExecContext(ctx, assetSchema); err != nil {
		return fmt.Errorf("sqlite: initialize asset history: %w", err)
	}
	type publication struct {
		batch string
		at    int64
	}
	points, err := scanRows(ctx, tx, func(rows *sql.Rows) (publication, error) {
		var p publication
		err := rows.Scan(&p.batch, &p.at)
		return p, storageError("read legacy asset publication", err)
	}, "SELECT b.batch,b.at FROM hist_batch b WHERE b.detail=1 AND b.at<? AND NOT EXISTS(SELECT 1 FROM asset_batch a WHERE a.batch=b.batch) ORDER BY b.at,b.batch", cutoff)
	if err != nil {
		return err
	}
	for _, p := range points {
		// This is the last opportunity to prove the original device before
		// its supporting rows expire. Never freeze a substituted observation.
		m, err := archivedManifest(ctx, tx, BatchPoint{ID: p.batch, At: stamp(p.at), Detail: true})
		if err != nil {
			return err
		}
		devices, _, err := replayDevices(ctx, tx, m, nil)
		if err != nil {
			return err
		}
		if err := recordAssetRows(ctx, tx, m, devices); err != nil {
			return err
		}
	}
	return nil
}

func hasTable(ctx context.Context, db *sql.Tx, name string) (bool, error) {
	var found bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", name).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("sqlite: inspect table %s: %w", name, err)
	}
	return found, nil
}

// ReadAssets loads current projections and the earlier detailed SQLite history, within one read generation.
func ReadAssets(ctx context.Context, root, batch string, from, to time.Time, sel device.Selector) ([]ledger.AssetObservation, map[string]bool, error) {
	var rows []ledger.AssetObservation
	known := map[string]bool{}
	err := Read(ctx, root, func(db *sql.DB) error {
		rows = []ledger.AssetObservation{}
		clear(known)
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return fmt.Errorf("sqlite: begin history read: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := checkHistorySchema(ctx, tx); err != nil {
			return err
		}
		return readAssetTables(ctx, tx, batch, from, to, sel, known, &rows)
	})
	if err != nil {
		return nil, nil, err
	}
	if rows == nil {
		rows = []ledger.AssetObservation{}
	}
	return rows, known, nil
}

func readAssetTables(ctx context.Context, tx *sql.Tx, batch string, from, to time.Time, sel device.Selector, known map[string]bool, rows *[]ledger.AssetObservation) error {
	for _, table := range []string{"asset_batch", "hist_batch"} {
		exists, err := hasTable(ctx, tx, table)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		ids, err := assetBatches(ctx, tx, table, batch, from, to)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if known[id] {
				continue
			}
			read := storedAssets
			if table == "hist_batch" {
				read = legacyAssets
			}
			part, err := read(ctx, tx, id, sel)
			if err != nil {
				return err
			}
			*rows = append(*rows, part...)
			known[id] = true
		}
		// A pinned publication outside the requested date window is a valid empty result.
		if batch != "" && !known[batch] && (!from.IsZero() || !to.IsZero()) {
			all, err := assetBatches(ctx, tx, table, batch, time.Time{}, time.Time{})
			if err != nil {
				return err
			}
			known[batch] = len(all) > 0
		}
	}
	return nil
}

func assetBatches(ctx context.Context, tx *sql.Tx, table, batch string, from, to time.Time) ([]string, error) {
	q := "SELECT batch FROM asset_batch WHERE 1=1"
	if table == "hist_batch" {
		q = "SELECT batch FROM hist_batch WHERE detail<>0"
	}
	var args []any
	if batch != "" {
		q += " AND batch=?"
		args = append(args, batch)
	}
	if !from.IsZero() {
		q += " AND at>=?"
		args = append(args, from.UnixNano())
	}
	if !to.IsZero() {
		q += " AND at<?"
		args = append(args, to.UnixNano())
	}
	r, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list asset batches: %w", err)
	}
	defer r.Close()
	var ids []string
	for r.Next() {
		var id string
		if err := r.Scan(&id); err != nil {
			return nil, fmt.Errorf("sqlite: batch id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := r.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list batches: %w", err)
	}
	return ids, nil
}

func storedAssets(ctx context.Context, tx *sql.Tx, batch string, sel device.Selector) ([]ledger.AssetObservation, error) {
	rows, err := tx.QueryContext(ctx, "SELECT payload FROM asset_observation WHERE batch=?", batch)
	if err != nil {
		return nil, fmt.Errorf("sqlite: read asset observations: %w", err)
	}
	defer rows.Close()
	var out []ledger.AssetObservation
	for rows.Next() {
		var b []byte
		var item ledger.AssetObservation
		if err := rows.Scan(&b); err != nil {
			return nil, fmt.Errorf("sqlite: observation: %w", err)
		}
		if err := json.Unmarshal(b, &item); err != nil {
			return nil, fmt.Errorf("sqlite: decode observation: %w", err)
		}
		if !item.VersionCoverage.Usable() {
			item.Version = ""
		}
		if sel.Match(item.Device) {
			out = append(out, item)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: read observations: %w", err)
	}
	return out, nil
}

func legacyAssets(ctx context.Context, tx *sql.Tx, batch string, sel device.Selector) ([]ledger.AssetObservation, error) {
	var body, receipts []byte
	if err := tx.QueryRowContext(ctx, "SELECT manifest,receipts FROM hist_batch WHERE batch=?", batch).Scan(&body, &receipts); err != nil {
		return nil, fmt.Errorf("sqlite: read history manifest: %w", err)
	}
	var m ledger.Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("sqlite: decode history manifest: %w", err)
	}
	if m.Batch != batch {
		return nil, errors.New("sqlite: inconsistent history batch id")
	}
	if len(receipts) > 0 {
		if err := json.Unmarshal(receipts, &m.Receipts); err != nil {
			return nil, fmt.Errorf("sqlite: decode history receipts: %w", err)
		}
	}
	query := "SELECT m.host,d.id,d.model FROM hist_member m JOIN hist_device d ON d.id=m.device WHERE m.batch=?"
	args := []any{batch}
	if !sel.Empty() && len(m.Index) == len(m.Devices) {
		hosts := m.ReadHosts(ledger.Selection{Selectors: []device.Selector{sel}})
		if len(hosts) == 0 {
			return ledger.AssetHistoryRows(m, nil, sel), nil
		}
		selected, err := json.Marshal(hosts)
		if err != nil {
			return nil, fmt.Errorf("sqlite: encode selected hosts: %w", err)
		}
		query += " AND m.host IN (SELECT value FROM json_each(?))"
		args = append(args, string(selected))
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: read historical members: %w", err)
	}
	defer rows.Close()
	var devs []*swtele.Device
	round := m.Round()
	for rows.Next() {
		var h, digest string
		var b []byte
		if err := rows.Scan(&h, &digest, &b); err != nil {
			return nil, fmt.Errorf("sqlite: member: %w", err)
		}
		if round.HostGap(h) != "" {
			continue
		}
		if string(evidence.DigestOf(b)) != digest {
			return nil, errors.New("sqlite: historical asset model digest mismatch")
		}
		var d swtele.Device
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, fmt.Errorf("sqlite: historical device: %w", err)
		}
		if h != d.Identity.Mgmt.String() {
			return nil, errors.New("sqlite: inconsistent history member identity")
		}
		devs = append(devs, &d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: read historical members: %w", err)
	}
	return ledger.AssetHistoryRows(m, devs, sel), nil
}
