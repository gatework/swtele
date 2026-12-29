package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/netops/v2/store/disk"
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
	// TempDir confines pending metric projections to the environment's run directory.
	// The standalone SDK leaves this empty to use SQLite's default scratch store.
	TempDir string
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
	var work metricWorkspace
	defer func() { err = errors.Join(err, work.close()) }()
	visited := false
	prepare := func(source *History) error {
		visited = true
		// A changed generation invalidates both the copy and the original
		// list of pending files. Recheck even expired publication checkpoints.
		if err := work.close(); err != nil {
			return err
		}
		indexed, err := source.indexedBatches(ctx, w.Pending)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(w.Pending, func(id string) bool { return !indexed[id] }) {
			return visit(source)
		}
		return work.project(ctx, w, source, indexed)
	}
	err = ReadHistory(ctx, root, prepare)
	if err == nil && !visited {
		err = work.project(ctx, w, nil, nil)
		// Even the first backfill can finish while the file-only projection
		// runs. If an archive appeared, repeat against its checkpoints.
		if checkErr := ReadHistory(ctx, root, prepare); visited || checkErr != nil {
			err = checkErr
		}
	}
	if err != nil || work.history == nil {
		return err
	}
	return visit(work.history)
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

type metricWorkspace struct {
	history *History
	dir     string
}

func (m *metricWorkspace) close() error {
	var err error
	if m.history != nil {
		err = m.history.db.Close()
		m.history = nil
	}
	if m.dir != "" {
		err = errors.Join(err, os.RemoveAll(m.dir))
		m.dir = ""
	}
	return storageError("close metric workspace", err)
}

func (m *metricWorkspace) dataSource(parent string) (string, error) {
	if parent == "" {
		return "", nil
	}
	if err := disk.PrepareDir(parent); err != nil {
		return "", storageError("prepare metric directory", err)
	}
	dir, err := os.MkdirTemp(parent, "metrics-")
	if err != nil {
		return "", storageError("create metric directory", err)
	}
	m.dir = dir
	path := filepath.Join(dir, "window.sqlite")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return "", storageError("create metric file", err)
	}
	if err = f.Close(); err != nil {
		return "", storageError("close metric file", err)
	}
	// The projection can exceed the page cache. Keep it and its journal in
	// this private directory while using memory for SQLite's transient sorts.
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_pragma=temp_store(MEMORY)"}
	return u.String(), nil
}

func (m *metricWorkspace) project(ctx context.Context, w MetricWindow, source *History, indexed map[string]bool) error {
	if err := ctx.Err(); err != nil {
		return storageError("project metrics", err)
	}
	dsn, err := m.dataSource(w.TempDir)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return storageError("open metric workspace", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	m.history = &History{db: db}
	if w.Daily {
		w.From = w.From.UTC().Truncate(24 * time.Hour)
		if day := w.To.UTC().Truncate(24 * time.Hour); w.To.After(day) {
			w.To = day.Add(24 * time.Hour)
		}
	}
	return m.history.transaction(ctx, false, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, schema+metricClockSchema); err != nil {
			return storageError("prepare metric workspace", err)
		}
		if source != nil {
			if err := source.copyMetrics(ctx, tx, w); err != nil {
				return err
			}
		}
		return w.appendFiles(ctx, tx, source, indexed)
	})
}

func (w MetricWindow) appendFiles(ctx context.Context, tx *sql.Tx, source *History, indexed map[string]bool) error {
	overlay := pendingMeasurements{MetricWindow: w, source: source}
	writer := measurementWriter{source: source, selected: []metrics.Metric{w.Metric}, save: overlay.write}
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
