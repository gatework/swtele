package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/gatework/swtele/metrics"
)

type pendingMeasurements struct {
	MetricWindow
	source *History
}

func (w pendingMeasurements) write(ctx context.Context, tx *sql.Tx, s sample) error {
	if !w.To.IsZero() && !s.at.Before(w.To) {
		return nil
	}
	if !w.From.IsZero() && s.at.Before(w.From) {
		if w.Daily && s.metric.Counter() {
			return w.baseline(ctx, tx, s)
		}
		return nil
	}
	if w.Daily && w.source != nil {
		if err := w.source.copyOpenDay(ctx, tx, s); err != nil {
			return err
		}
	}
	return writeSample(ctx, tx, s)
}

// Only the latest preceding observation can contribute to the first visible
// counter interval. Preserve ties and sealed days owned by the archive.
func (w pendingMeasurements) baseline(ctx context.Context, tx *sql.Tx, s sample) error {
	day := s.at.UTC().Truncate(24 * time.Hour)
	b := newBucket(s, day)
	b.observe(s.at.UnixNano(), s.value, s.identityBody, s.name, s.port, s.sinceClear, s.windowSeconds)
	body, err := json.Marshal(b)
	if err != nil {
		return storageError("encode pending counter baseline", err)
	}
	const q = `INSERT INTO hist_day(metric,host,generation,port_key,day,summary,identity)
		SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE NOT EXISTS(
		SELECT 1 FROM hist_day WHERE metric=?1 AND host=?2 AND generation=?3 AND port_key=?4 AND day>?5 AND day<?8)
		ON CONFLICT(metric,host,generation,port_key,day) DO UPDATE SET summary=excluded.summary,identity=excluded.identity
		WHERE hist_day.sealed=0 AND hist_day.summary->>'$.last_at' < excluded.summary->>'$.last_at'`
	res, err := tx.ExecContext(ctx, q, s.metric, s.host, s.generation, s.key, day.UnixNano(), body, s.identity, w.From.UnixNano())
	if err != nil {
		return storageError("record pending counter baseline", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return storageError("check pending counter baseline", err)
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM hist_day WHERE metric=? AND host=? AND generation=? AND port_key=? AND day<?", s.metric, s.host, s.generation, s.key, day.UnixNano())
	return storageError("replace pending counter baseline", err)
}

const (
	sampleRows = `SELECT s.metric,s.host,s.generation,s.port_key,s.sampled,s.batch,s.name,s.port,s.value,s.identity,
		i.id,i.device_id,i.identity FROM hist_sample s JOIN hist_identity i ON i.id=s.identity WHERE metric=? AND sampled>=? AND sampled<?`
	clearRows = `SELECT c.metric,c.host,c.generation,c.port_key,c.sampled,c.age_ns,i.id,i.device_id,i.identity
 FROM hist_counter_clear c JOIN hist_sample s USING(metric,host,generation,port_key,sampled)
 JOIN hist_identity i ON i.id=s.identity WHERE metric=? AND sampled>=? AND sampled<?`
	windowRows = `SELECT w.metric,w.host,w.generation,w.port_key,w.sampled,w.window_seconds,i.id,i.device_id,i.identity
 FROM hist_rate_window w JOIN hist_sample s USING(metric,host,generation,port_key,sampled)
 JOIN hist_identity i ON i.id=s.identity WHERE metric=? AND sampled>=? AND sampled<?`
	insertSample = "INSERT INTO hist_sample VALUES(?,?,?,?,?,?,?,?,?,?)"
	dayRows      = `SELECT d.metric,d.host,d.generation,d.port_key,d.day,d.summary,d.carry,d.identity,d.sealed,
		i.id,i.device_id,i.identity FROM hist_day d JOIN hist_identity i ON i.id=d.identity WHERE metric=? AND day>=? AND day<?`
	insertDay = "INSERT INTO hist_day VALUES(?,?,?,?,?,?,?,?,?)"
)

// Copying raw points needs no ORDER BY. Sorting here could allocate a large
// temporary B-tree on the source's read-only, in-memory VFS.
func (h *History) copyMetrics(ctx context.Context, tx *sql.Tx, w MetricWindow) error {
	if err := h.copyInterruptions(ctx, tx, w); err != nil {
		return err
	}
	if !w.Daily {
		query, args := metricQuery("", "", w.Metric, w.From, w.To, w.Filter)
		if err := h.copySamples(ctx, tx, query, args, w.Metric); err != nil {
			return err
		}
	}
	from := w.From.UTC().Truncate(24 * time.Hour)
	query, args := metricQuery(dayRows, "", w.Metric, from, w.To, w.Filter)
	if err := h.copyMetricRows(ctx, tx, query, args, insertDay); err != nil {
		return err
	}
	if !w.Daily || from.IsZero() || !w.Metric.Counter() {
		return nil
	}
	const predecessor = dayRows + ` AND NOT EXISTS(SELECT 1 FROM hist_day p WHERE
		p.metric=d.metric AND p.host=d.host AND p.generation=d.generation AND p.port_key=d.port_key
		AND p.day>d.day AND p.day<?3)`
	query, args = metricQuery(predecessor, "", w.Metric, time.Time{}, from, w.Filter)
	return h.copyMetricRows(ctx, tx, query, args, insertDay)
}

func (h *History) copyInterruptions(ctx context.Context, tx *sql.Tx, w MetricWindow) error {
	if !h.legacyMetrics {
		if err := h.copyMetricClocks(ctx, tx, w, "SELECT host,generation,at FROM hist_metric_clock WHERE metric=? AND at>=? AND at<?", insertMetricClock); err != nil {
			return err
		}
	}
	return h.copyMetricClocks(ctx, tx, w, "SELECT host,generation,at FROM hist_metric_gap WHERE metric=? AND at>=? AND at<?", insertMetricGap)
}

func (h *History) copyMetricClocks(ctx context.Context, tx *sql.Tx, w MetricWindow, selectSQL, insertSQL string) error {
	f := w.Filter
	f.Port = "" // Observation clocks apply to the entire device dimension.
	from := w.From
	if w.Daily {
		from = time.Time{}
	}
	query, args := metricQuery(selectSQL, "", w.Metric, from, w.To, f)
	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return storageError("read metric gaps", err)
	}
	defer rows.Close()
	for rows.Next() {
		var host, generation string
		var at int64
		if err := rows.Scan(&host, &generation, &at); err != nil {
			return storageError("read metric gap", err)
		}
		if _, err := tx.ExecContext(ctx, insertSQL, w.Metric, host, generation, at); err != nil {
			return storageError("copy metric gap", err)
		}
	}
	return storageError("read metric gaps", rows.Err())
}

// A daily query needs raw rows only when a pending observation can change
// that bucket. Load it once before the first insert for deduplication and
// rebuilding out-of-order samples. Sealed summaries never accept inserts.
func (h *History) copyOpenDay(ctx context.Context, tx *sql.Tx, s sample) error {
	day := s.at.UTC().Truncate(24 * time.Hour)
	lo, hi := day.UnixNano(), day.Add(24*time.Hour).UnixNano()
	const q = `SELECT EXISTS(SELECT 1 FROM hist_day d
		WHERE metric=? AND host=? AND generation=? AND port_key=? AND day=? AND sealed=0
		AND NOT EXISTS (SELECT 1 FROM hist_sample s WHERE s.metric=d.metric AND s.host=d.host
		AND s.generation=d.generation AND s.port_key=d.port_key AND s.sampled>=d.day AND s.sampled<?))`
	var needed bool
	if err := tx.QueryRowContext(ctx, q, s.metric, s.host, s.generation, s.key, lo, hi).Scan(&needed); err != nil {
		return storageError("inspect pending metric day", err)
	}
	if !needed {
		return nil
	}
	return h.copySamples(ctx, tx, " AND host=? AND generation=? AND port_key=?", []any{s.metric, lo, hi, s.host, s.generation, s.key}, s.metric)
}

// The overlay must carry reset evidence from existing points as well as
// newly indexed ones, particularly when rebuilding a day out of order.
func (h *History) copySamples(ctx context.Context, tx *sql.Tx, where string, args []any, m metrics.Metric) error {
	if err := h.copyMetricRows(ctx, tx, sampleRows+where, args, insertSample); err != nil {
		return err
	}
	if m.Windowed() && !h.legacyWindows {
		return h.copyMetricRows(ctx, tx, windowRows+where, args, insertWindow)
	}
	if m.Counter() && !h.legacyClears {
		return h.copyMetricRows(ctx, tx, clearRows+where, args, insertClear)
	}
	return nil
}

func (h *History) copyMetricRows(ctx context.Context, tx *sql.Tx, query string, args []any, insert string) error {
	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return storageError("read metric workspace", err)
	}
	defer rows.Close()
	identities, err := tx.PrepareContext(ctx, "INSERT OR IGNORE INTO hist_identity VALUES(?,?,?)")
	if err != nil {
		return storageError("prepare archived identity copy", err)
	}
	defer identities.Close()
	records, err := tx.PrepareContext(ctx, insert)
	if err != nil {
		return storageError("prepare archived metric copy", err)
	}
	defer records.Close()
	columns, err := rows.Columns()
	if err != nil {
		return storageError("read metric columns", err)
	}
	n := len(columns) - 3
	values := make([]any, n)
	dest := make([]any, n, n+3)
	for i := range values {
		dest[i] = &values[i]
	}
	var ref, id string
	var body []byte
	dest = append(dest, &ref, &id, &body)
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return storageError("read archived metric", err)
		}
		if _, err := identities.ExecContext(ctx, ref, id, body); err != nil {
			return storageError("copy archived identity", err)
		}
		if _, err := records.ExecContext(ctx, values...); err != nil {
			return storageError("copy archived metric", err)
		}
	}
	return storageError("copy metric rows", rows.Err())
}
