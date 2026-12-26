package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/metrics"
)

// MetricWindow selects one metric and a half-open sample or UTC-day window.
// Load provides a single file projection at a time, in publication order.
type MetricWindow struct {
	Metric   metrics.Metric
	Filter   history.MetricFilter
	From, To time.Time
	Daily    bool
	Pending  []string
	Load     func(context.Context, string) (history.Projection, error)
}

// ReadMetrics merges observations missing from the archive without writing to it.
// The visitor sees a completed workspace only after the source generation has
// been checked. An up-to-date archive needs no copy.
func ReadMetrics(ctx context.Context, root string, w MetricWindow, visit func(*History) error) (err error) {
	if visit == nil || len(w.Pending) > 0 && w.Load == nil {
		return errors.New("sqlite: metric read requires a query and a loader for pending observations")
	}
	if len(w.Pending) == 0 {
		return ReadHistory(ctx, root, visit)
	}
	var work *History
	closeWork := func() error {
		if work == nil {
			return nil
		}
		err := work.db.Close()
		work = nil
		return storageError("close metric workspace", err)
	}
	defer func() { err = errors.Join(err, closeWork()) }()
	visited := false
	prepare := func(source *History) error {
		visited = true
		// A changed generation invalidates both the copy and the original
		// list of pending files. Recheck even expired publication checkpoints.
		if err := closeWork(); err != nil {
			return err
		}
		indexed, err := source.indexedBatches(ctx, w.Pending)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(w.Pending, func(id string) bool { return !indexed[id] }) {
			return visit(source)
		}
		work, err = w.project(ctx, source, indexed)
		return err
	}
	err = ReadHistory(ctx, root, prepare)
	if err == nil && !visited {
		work, err = w.project(ctx, nil, nil)
		// Even the first backfill can finish while the file-only projection
		// runs. If an archive appeared, repeat against its checkpoints.
		if checkErr := ReadHistory(ctx, root, prepare); visited || checkErr != nil {
			err = checkErr
		}
	}
	if err != nil || work == nil {
		return err
	}
	return visit(work)
}

// indexedBatches binds a single JSON array per chunk, independent of SQLite's
// variable limit. The archive owns a batch after indexing, even after pruning.
func (h *History) indexedBatches(ctx context.Context, ids []string) (map[string]bool, error) {
	indexed := make(map[string]bool)
	for chunk := range slices.Chunk(ids, 1024) {
		body, err := json.Marshal(chunk)
		if err != nil {
			return nil, storageError("encode pending batch IDs", err)
		}
		rows, err := scanRows(ctx, h.db, func(row *sql.Rows) (string, error) {
			var id string
			err := row.Scan(&id)
			return id, storageError("read indexed batch ID", err)
		}, "SELECT b.batch FROM json_each(?) j CROSS JOIN hist_batch b ON b.batch=j.value", string(body))
		if err != nil {
			return nil, err
		}
		for _, id := range rows {
			indexed[id] = true
		}
	}
	return indexed, nil
}

func (w MetricWindow) project(ctx context.Context, source *History, indexed map[string]bool) (*History, error) {
	// SQLite treats an empty filename as a private temporary database. Pages
	// beyond its cache may spill, and closing the sole connection deletes it.
	db, err := sql.Open("sqlite", "")
	if err != nil {
		return nil, storageError("open metric workspace", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	h := &History{db: db}
	if w.Daily {
		w.From = w.From.UTC().Truncate(24 * time.Hour)
		if day := w.To.UTC().Truncate(24 * time.Hour); w.To.After(day) {
			w.To = day.Add(24 * time.Hour)
		}
	}
	err = h.transaction(ctx, false, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return storageError("prepare metric workspace", err)
		}
		if source != nil {
			if err := source.copyMetrics(ctx, tx, w); err != nil {
				return err
			}
		}
		return w.appendFiles(ctx, tx, source, indexed)
	})
	return h, err
}

func (w MetricWindow) appendFiles(ctx context.Context, tx *sql.Tx, source *History, indexed map[string]bool) error {
	overlay := pendingMeasurements{MetricWindow: w, source: source}
	writer := measurementWriter{selected: []metrics.Metric{w.Metric}, save: overlay.write}
	if w.Filter.Port != "" {
		key := swtele.InterfaceKey(w.Filter.Port)
		writer.port = func(name string) bool { return swtele.InterfaceKey(name) == key }
	}
	for _, id := range w.Pending {
		if indexed[id] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return storageError("load pending metric batch", err)
		}
		p, err := w.Load(ctx, id)
		if err != nil {
			return fmt.Errorf("sqlite: load pending metric batch %s: %w", id, err)
		}
		if p.Ledger == nil || p.Ledger.Batch != id || !p.Ledger.At.Equal(p.Manifest.At) || p.Manifest.Batch != id || p.Snapshot.Batch != id {
			return fmt.Errorf("%w: pending metric batch %s", ErrBatchConflict, id)
		}
		if w.Filter.Host.IsValid() {
			host := w.Filter.Host.Unmap().String()
			d, found := p.Snapshot.Devices[host]
			if !found {
				continue
			}
			p.Snapshot.Devices = map[string]metrics.Device{host: d}
		}
		if err := writer.write(ctx, tx, p); err != nil {
			return err
		}
	}
	return nil
}
