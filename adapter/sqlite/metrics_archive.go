package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/metrics"
)

// Store one complete observation per metric and generation, independent of
// port count. Comparing this clock with a series detects missing fields and
// entire missing ports without a dense matrix of per-port tombstones.
const metricClockSchema = `
CREATE TABLE IF NOT EXISTS hist_metric_clock (
 metric TEXT NOT NULL, host TEXT NOT NULL, generation TEXT NOT NULL, at INTEGER NOT NULL,
 PRIMARY KEY(metric,host,generation,at)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hist_counter_clear (
 metric TEXT NOT NULL, host TEXT NOT NULL, generation TEXT NOT NULL, port_key TEXT NOT NULL, sampled INTEGER NOT NULL,
 age_ns INTEGER NOT NULL CHECK(age_ns >= 0),
 PRIMARY KEY(metric,host,generation,port_key,sampled),
 FOREIGN KEY(metric,host,generation,port_key,sampled) REFERENCES hist_sample ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hist_rate_window (
 metric TEXT NOT NULL, host TEXT NOT NULL, generation TEXT NOT NULL, port_key TEXT NOT NULL, sampled INTEGER NOT NULL,
 window_seconds REAL NOT NULL CHECK(window_seconds > 0),
 PRIMARY KEY(metric,host,generation,port_key,sampled),
 FOREIGN KEY(metric,host,generation,port_key,sampled) REFERENCES hist_sample ON DELETE CASCADE
) WITHOUT ROWID;`

// Keep companion evidence optional so older archives remain readable in place.
const clearAgeSQL = `(SELECT age_ns FROM hist_counter_clear c WHERE c.metric=s.metric
 AND c.host=s.host AND c.generation=s.generation AND c.port_key=s.port_key AND c.sampled=s.sampled)`
const windowSQL = `(SELECT window_seconds FROM hist_rate_window w WHERE w.metric=s.metric
 AND w.host=s.host AND w.generation=s.generation AND w.port_key=s.port_key AND w.sampled=s.sampled)`
const insertWindow = "INSERT INTO hist_rate_window VALUES(?,?,?,?,?,?)"
const insertClear = "INSERT INTO hist_counter_clear VALUES(?,?,?,?,?,?)"

func clearAge(n sql.NullInt64) swtele.Opt[time.Duration] {
	return swtele.Opt[time.Duration]{V: time.Duration(n.Int64), OK: n.Valid}
}

// A run is a consecutive set of samples with the same recorded selection identity.
// Keep earlier runs so a daily query still honors selector gaps after raw expiry.
type dayBucket struct {
	dayRun
	// Count only points indexed with the dimension clock, across all runs.
	Clocked int      `json:"clocked,omitempty"`
	Earlier []dayRun `json:"earlier,omitempty"`
}

type dayRun struct {
	history.DailyMetric
	Identity   json.RawMessage           `json:"sample_identity"`
	First      json.Number               `json:"first"`
	FirstClear swtele.Opt[time.Duration] `json:"first_clear_ns,omitzero"`
	FirstAt    int64                     `json:"first_at"`
	LastAt     int64                     `json:"last_at"`
}

type sample struct {
	legacy                bool
	generation, deviceID  string
	identityBody          json.RawMessage
	identity              string
	metric                metrics.Metric
	host, name, port, key string
	batch                 string
	at                    time.Time
	value                 json.Number
	sinceClear            swtele.Opt[time.Duration]
	windowSeconds         float64
}

func writeMetrics(ctx context.Context, tx *sql.Tx, p history.Projection) error {
	return measurementWriter{selected: metrics.Metrics(), save: writeSample}.write(ctx, tx, p)
}

// A temporary read can restrict the metric, port and observation window while
// retaining the writer's identity validation and refreshed-host semantics.
type measurementWriter struct {
	source   *History
	selected []metrics.Metric
	port     func(string) bool
	save     func(context.Context, *sql.Tx, sample) error
}

func (w measurementWriter) write(ctx context.Context, tx *sql.Tx, p history.Projection) error {
	s := p.Snapshot
	if len(s.Devices) == 0 {
		return nil
	}
	if s.Schema != metrics.Schema || s.Batch != p.Manifest.Batch || !s.At.Equal(p.Manifest.At) {
		return fmt.Errorf("%w: metrics of %s", ErrBatchConflict, s.Batch)
	}
	s = history.ObservedMetrics(p.Manifest, s)
	identities, err := registerMetricIdentities(ctx, tx, p, s)
	if err != nil {
		return err
	}
	for _, metric := range w.selected {
		legacy := map[string]bool{}
		if err := w.recordMetricClocks(ctx, tx, s, metric, legacy); err != nil {
			return err
		}
		for _, series := range metrics.Trend([]metrics.Snapshot{s}, metric, nil, w.port) {
			for _, p := range series.Points {
				x := sample{legacy: legacy[series.Mgmt],
					generation: series.DeviceKey, deviceID: series.DeviceID, identityBody: identities[series.Mgmt], identity: string(evidence.DigestOf(identities[series.Mgmt])),
					metric: metric, host: series.Mgmt, name: series.Device, port: series.Port, key: swtele.InterfaceKey(series.Port),
					batch: s.Batch, at: p.At.UTC(), value: p.Value, sinceClear: p.SinceClear, windowSeconds: p.WindowSeconds,
				}
				if err := w.save(ctx, tx, x); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

const (
	insertMetricClock = "INSERT OR IGNORE INTO hist_metric_clock VALUES(?,?,?,?)"
	insertMetricGap   = "INSERT OR IGNORE INTO hist_metric_gap VALUES(?,?,?,?)"
)

// Legacy raw samples carry no coverage clock. Replaying an already indexed
// instant cannot retroactively assign coverage to other ports at that time.
// Pending daily overlays load open-day samples lazily, so consult their source.
func (w measurementWriter) legacyInstant(ctx context.Context, tx *sql.Tx, metric metrics.Metric, host, generation string, at int64) (bool, error) {
	// A sealed bucket retains only the endpoints of each run. Never infer
	// that a timestamp inside a run was itself a valid port measurement.
	const raw = `SELECT EXISTS(SELECT 1 FROM hist_sample
 WHERE metric=?1 AND sampled=?2 AND host=?3 AND generation=?4)
 OR EXISTS(SELECT 1 FROM hist_day WHERE metric=?1 AND host=?3 AND generation=?4 AND day=?5 AND sealed=1
 AND (?2 IN (summary->>'$.first_at',summary->>'$.last_at') OR EXISTS(
 SELECT 1 FROM json_each(summary,'$.earlier') WHERE ?2 IN (value->>'$.first_at',value->>'$.last_at'))))`
	var present bool
	row := tx.QueryRowContext
	if w.source != nil {
		row = w.source.db.QueryRowContext
	}
	if err := row(ctx, raw, metric, at, host, generation, time.Unix(0, at).UTC().Truncate(24*time.Hour).UnixNano()).Scan(&present); err != nil || !present {
		return false, storageError("find legacy metric instant", err)
	}
	var clocked bool
	err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM hist_metric_clock WHERE metric=? AND host=? AND generation=? AND at=?)", metric, host, generation, at).Scan(&clocked)
	return !clocked, storageError("read metric clock", err)
}

func (w measurementWriter) recordMetricClocks(ctx context.Context, tx *sql.Tx, s metrics.Snapshot, metric metrics.Metric, legacy map[string]bool) error {
	for host, d := range s.Devices {
		at := metric.ObservationTime(d, s.At)
		if at.IsZero() {
			continue
		}
		insert := insertMetricClock
		if metric.Interrupted(d) {
			insert = insertMetricGap
		} else {
			old, err := w.legacyInstant(ctx, tx, metric, host, d.DeviceKey, at.UnixNano())
			if err != nil {
				return err
			}
			if old {
				legacy[host] = true
				continue
			}
		}
		if _, err := tx.ExecContext(ctx, insert, metric, host, d.DeviceKey, at.UnixNano()); err != nil {
			return storageError("record metric observation", err)
		}
	}
	return nil
}

func registerMetricIdentities(ctx context.Context, tx *sql.Tx, p history.Projection, s metrics.Snapshot) (map[string]json.RawMessage, error) {
	identities := make(map[string]json.RawMessage, len(s.Devices))
	for _, d := range p.Ledger.Devices() {
		host := d.Identity.Mgmt.String()
		metric, needed := s.Devices[host]
		if !needed {
			continue
		}
		id := d.SelectionIdentity(d.Identity).Normalize()
		if metric.ID != id.ID || metric.DeviceKey != swtele.ObservationKey(id) {
			return nil, fmt.Errorf("%w: metric identity %s in %s", ErrBatchConflict, host, s.Batch)
		}
		b, err := json.Marshal(id)
		if err != nil {
			return nil, storageError("register sampling identity", err)
		}
		key := string(evidence.DigestOf(b))
		identities[host] = b
		if _, err := tx.ExecContext(ctx, "INSERT INTO hist_identity(id,device_id,identity) VALUES(?,?,?) ON CONFLICT DO NOTHING", key, id.ID, b); err != nil {
			return nil, storageError("register sampling identity", err)
		}
	}
	if len(identities) != len(s.Devices) {
		return nil, fmt.Errorf("%w: unknown metric host in %s", ErrBatchConflict, s.Batch)
	}
	return identities, nil
}

func writeSampleTiming(ctx context.Context, tx *sql.Tx, s sample) error {
	if s.sinceClear.OK {
		if _, err := tx.ExecContext(ctx, insertClear, s.metric, s.host, s.generation, s.key, s.at.UnixNano(), int64(s.sinceClear.V)); err != nil {
			return storageError("record counter clear", err)
		}
	}
	if s.windowSeconds > 0 {
		if _, err := tx.ExecContext(ctx, insertWindow, s.metric, s.host, s.generation, s.key, s.at.UnixNano(), s.windowSeconds); err != nil {
			return storageError("record rate window", err)
		}
	}
	return nil
}

func writeSample(ctx context.Context, tx *sql.Tx, s sample) error {
	day := s.at.UTC().Truncate(24 * time.Hour)
	// An expired raw point cannot reopen a finalized bucket. An old capture
	// for a previously unseen series/day can still initialize its summary.
	res, err := tx.ExecContext(ctx, `INSERT INTO hist_sample
      SELECT ?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS
      (SELECT 1 FROM hist_day WHERE metric=? AND host=? AND generation=? AND port_key=? AND day=? AND sealed=1)
      ON CONFLICT DO NOTHING`, s.metric, s.host, s.generation, s.key, s.at.UnixNano(), s.batch, s.name, s.port, s.value.String(), s.identity, s.metric, s.host, s.generation, s.key, day.UnixNano())
	if err != nil {
		return storageError("insert metric point", err)
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return storageError("insert metric point", err)
	}
	if err := writeSampleTiming(ctx, tx, s); err != nil {
		return err
	}
	var b []byte
	err = tx.QueryRowContext(ctx, "SELECT summary FROM hist_day WHERE metric=? AND host=? AND generation=? AND port_key=? AND day=?", s.metric, s.host, s.generation, s.key, day.UnixNano()).Scan(&b)
	var bucket dayBucket
	switch {
	case errors.Is(err, sql.ErrNoRows):
		bucket = newBucket(s, day)
	case err != nil:
		return storageError("read metric bucket", err)
	default:
		if err := json.Unmarshal(b, &bucket); err != nil {
			return storageError("read metric bucket", err)
		}
	}
	clocked := bucket.Clocked
	if !s.legacy {
		clocked++
	}
	if bucket.Count > 0 && s.at.UnixNano() < bucket.LastAt {
		bucket = newBucket(s, day)
		rows, err := tx.QueryContext(ctx, `SELECT sampled,value,name,port,i.identity,`+clearAgeSQL+","+windowSQL+` FROM hist_sample s JOIN hist_identity i ON i.id=s.identity WHERE metric=? AND host=? AND generation=? AND port_key=? AND sampled>=? AND sampled<? ORDER BY sampled`, s.metric, s.host, s.generation, s.key, day.UnixNano(), day.Add(24*time.Hour).UnixNano())
		if err != nil {
			return storageError("rebuild metric bucket", err)
		}
		defer rows.Close()
		for rows.Next() {
			var at int64
			var v string
			var name, port string
			var identity []byte
			var age sql.NullInt64
			var window sql.NullFloat64
			if err := rows.Scan(&at, &v, &name, &port, &identity, &age, &window); err != nil {
				return storageError("rebuild metric bucket", err)
			}
			bucket.observe(at, json.Number(v), identity, name, port, clearAge(age), window.Float64)
		}
		if err := rows.Err(); err != nil {
			return storageError("rebuild metric bucket", err)
		}
	} else {
		bucket.observe(s.at.UnixNano(), s.value, s.identityBody, s.name, s.port, s.sinceClear, s.windowSeconds)
	}
	bucket.Clocked = clocked
	b, err = json.Marshal(bucket)
	if err != nil {
		return storageError("store metric bucket", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO hist_day(metric,host,generation,port_key,day,summary,identity) VALUES(?,?,?,?,?,?,?)
      ON CONFLICT(metric,host,generation,port_key,day) DO UPDATE SET summary=excluded.summary, identity=CASE WHEN excluded.summary->>'$.last_at' > hist_day.summary->>'$.last_at' THEN excluded.identity ELSE hist_day.identity END`, s.metric, s.host, s.generation, s.key, day.UnixNano(), b, s.identity)
	return storageError("store metric bucket", err)
}

func newBucket(s sample, day time.Time) dayBucket {
	return dayBucket{DeviceID: s.deviceID, DeviceKey: s.generation, Day: day, Mgmt: s.host, Metric: s.metric}
}

func counter(v json.Number) uint64 { n, _ := strconv.ParseUint(v.String(), 10, 64); return n }
func increment(b *history.DailyMetric, prior, next json.Number, elapsed time.Duration, age swtele.Opt[time.Duration]) {
	old, n := counter(prior), counter(next)
	if n < old || (swtele.Counters{SinceClear: age}).ClearedDuring(elapsed) {
		b.Resets++
		return
	}
	b.Intervals++
	b.ElapsedSeconds += elapsed.Seconds()
	total := new(big.Int)
	total.SetString(b.Growth, 10)
	b.Growth = total.Add(total, new(big.Int).SetUint64(n-old)).String()
}
func (b *dayBucket) observe(at int64, v json.Number, identity json.RawMessage, name, port string, age swtele.Opt[time.Duration], window float64) {
	if b.Count > 0 && (b.Device != name || !bytes.Equal(identity, b.Identity)) {
		b.Earlier = append(b.Earlier, b.dayRun)
		b.dayRun = dayRun{DeviceID: b.DeviceID, DeviceKey: b.DeviceKey, Day: b.Day, Mgmt: b.Mgmt, Metric: b.Metric}
	}
	b.Identity, b.Device, b.Port = identity, name, port
	if b.Metric.Windowed() {
		if b.Count == 0 {
			b.WindowSeconds = window
		} else if !b.Metric.WindowsComparable(b.WindowSeconds, window) {
			b.WindowSeconds, b.Interrupted = 0, true
		}
	}
	b.add(at, v, age)
}

func (b *dayRun) add(at int64, v json.Number, age swtele.Opt[time.Duration]) {
	if b.Count == 0 {
		b.First, b.Min, b.Max, b.FirstAt, b.FirstClear = v, v, v, at, age
	}
	if b.Metric.Counter() {
		if b.Count > 0 {
			increment(&b.DailyMetric, b.Last, v, stamp(at).Sub(stamp(b.LastAt)), age)
		}
		if counter(v) < counter(b.Min) {
			b.Min = v
		}
		if counter(v) > counter(b.Max) {
			b.Max = v
		}
	} else {
		x, _ := v.Float64()
		lo, _ := b.Min.Float64()
		hi, _ := b.Max.Float64()
		if x < lo {
			b.Min = v
		}
		if x > hi {
			b.Max = v
		}
		if b.Mean == nil {
			b.Mean = new(float64)
		}
		*b.Mean += (x - *b.Mean) / float64(b.Count+1)
	}
	b.Last, b.LastAt = v, at
	b.Count++
}
