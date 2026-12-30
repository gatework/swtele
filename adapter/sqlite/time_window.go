package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

// Both selector forms refer to the identity saved alongside the metric.
func matchesMetric(f history.MetricFilter, body []byte, name string) (bool, error) {
	if f.Positional.Empty() && f.Flags.Empty() {
		return true, nil
	}
	var d device.Device
	if err := json.Unmarshal(body, &d); err != nil {
		return false, storageError("decode metric identity", err)
	}
	return f.Positional.MatchNames(d, name) && f.Flags.MatchNames(d, name), nil
}

// attachments reads already projected observations by sample time.
func (h *History) attachments(ctx context.Context, ip, mac string, from, to time.Time) ([]locate.Sighting, error) {
	lo, hi := bounds(from, to)
	return scanRows(ctx, h.db, func(r *sql.Rows) (locate.Sighting, error) {
		var s locate.Sighting
		var b []byte
		if err := r.Scan(&b); err != nil {
			return s, storageError("decode attachment", err)
		}
		err := json.Unmarshal(b, &s)
		s.IP = s.IP.Unmap()
		return s, storageError("decode attachment", err)
	}, "SELECT payload FROM hist_endpoint WHERE sampled>=? AND sampled<? AND (?='' OR ip IN (?,?)) AND (?='' OR mac=?) ORDER BY sampled,ip,mac,host,port", lo, hi, ip, ip, mappedIP(ip), mac, mac)
}

// Both series queries use the same exact device and canonical port constraints.
func metricQuery(query, order string, m metrics.Metric, from, to time.Time, filter history.MetricFilter) (string, []any) {
	lo, hi := bounds(from, to)
	args := []any{m, lo, hi}
	if filter.Host.IsValid() {
		query += " AND host=?"
		args = append(args, filter.Host.Unmap().String())
	}
	if filter.Port != "" {
		query += " AND port_key=?"
		args = append(args, swtele.InterfaceKey(filter.Port))
	}
	if order != "" {
		query += " ORDER BY " + order
	}
	return query, args
}

// Samples returns exact, ordered sample series by observation time. The first
// point of each requested interval carries no inferred counter growth.
func (h *History) Samples(ctx context.Context, m metrics.Metric, from, to time.Time, filter history.MetricFilter) ([]metrics.Series, error) {
	previous := "NULL"
	if !h.legacyMetrics {
		previous = `(SELECT MAX(c.at) FROM hist_metric_clock c WHERE c.metric=s.metric AND c.host=s.host AND c.generation=s.generation AND c.at<s.sampled)`
	}
	windowExpr := "NULL"
	if !h.legacyWindows && m.Windowed() {
		windowExpr = windowSQL
	}
	ageExpr := "NULL"
	if !h.legacyClears && m.Counter() {
		ageExpr = clearAgeSQL
	}
	query, args := metricQuery(`SELECT host,generation,i.device_id,name,port_key,port,batch,sampled,value,i.identity,
 (SELECT MAX(g.at) FROM hist_metric_gap g WHERE g.metric=s.metric AND g.host=s.host AND g.generation=s.generation AND g.at<=s.sampled), `+previous+", "+ageExpr+", "+windowExpr+`
 FROM hist_sample s JOIN hist_identity i ON i.id=s.identity
     WHERE metric=? AND sampled>=? AND sampled<?`, "host,generation,port_key,sampled", m, from, to, filter)
	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: metric samples: %w", err)
	}
	defer rows.Close()
	var out []metrics.Series
	var oldKey string
	gap := false
	for rows.Next() {
		var host, generation, deviceID, name, key, port, batch, v string
		var at int64
		var ident []byte
		var interrupted, observed, age sql.NullInt64
		var window sql.NullFloat64
		if err := rows.Scan(&host, &generation, &deviceID, &name, &key, &port, &batch, &at, &v, &ident, &interrupted, &observed, &age, &window); err != nil {
			return nil, fmt.Errorf("sqlite: metric sample: %w", err)
		}
		match, err := matchesMetric(filter, ident, name)
		if err != nil {
			return nil, err
		}
		if !match {
			// A period outside the selection cannot contribute counter growth
			// or establish a sustained gauge trend for the selected devices.
			gap = true
			continue
		}
		if gap || len(out) == 0 || out[len(out)-1].Mgmt != host || out[len(out)-1].DeviceKey != generation || oldKey != key {
			out = append(out, metrics.Series{DeviceID: deviceID, DeviceKey: generation, Metric: m, Mgmt: host, Device: name, Port: port})
			oldKey = key
			gap = false
		}
		s := &out[len(out)-1]
		p := metrics.Point{Batch: batch, At: stamp(at), Value: json.Number(v), SinceClear: clearAge(age), WindowSeconds: window.Float64}
		if n := len(s.Points); n > 0 {
			prev := s.Points[n-1]
			p.AfterGap = interruptedSince(prev.At.UnixNano(), interrupted, observed) || !m.WindowsComparable(prev.WindowSeconds, p.WindowSeconds)
		}
		if n := len(s.Points); n > 0 && m.Counter() && !p.AfterGap {
			prior := s.Points[n-1]
			elapsed := p.At.Sub(prior.At)
			p.CompareCounter(swtele.Some(counter(prior.Value)), swtele.Some(counter(p.Value)), elapsed)
		}
		s.Points = append(s.Points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: metric samples: %w", err)
	}
	return out, nil
}

func interruptedSince(at int64, failed, observed sql.NullInt64) bool {
	return failed.Valid && failed.Int64 > at || observed.Valid && observed.Int64 > at
}

// A late import can predate the checkpoint retained by a previous prune.
// Both reads and further pruning must keep the newest recorded baseline.
const priorSummary = `coalesce((SELECT p.summary FROM hist_day p
	WHERE p.metric=d.metric AND p.host=d.host AND p.generation=d.generation AND p.port_key=d.port_key
	AND p.day<d.day AND (d.carry IS NULL OR p.summary->>'$.last_at' > d.carry->>'$.last_at')
	ORDER BY p.day DESC LIMIT 1),d.carry)`

// Daily returns UTC buckets and assigns the interval between consecutive
// buckets to the day on which the later observation was taken.
func (h *History) Daily(ctx context.Context, m metrics.Metric, from, to time.Time, filter history.MetricFilter) ([]history.DailyMetric, error) {
	prior := "NULL"
	if m.Counter() {
		prior = priorSummary
	}
	// The daily summary counts valid points across identity runs. An extra
	// dimension observation before the last point proves a missing field.
	clocks := "NULL, 0"
	if !h.legacyMetrics {
		clocks = `(SELECT MAX(c.at) FROM hist_metric_clock c WHERE c.metric=d.metric AND c.host=d.host AND c.generation=d.generation AND c.at<d.day),
 (SELECT count(*) FROM hist_metric_clock c WHERE c.metric=d.metric AND c.host=d.host AND c.generation=d.generation AND c.at>=d.day AND c.at<=CAST(d.summary->>'$.last_at' AS INTEGER))`
	}
	query, args := metricQuery(`SELECT d.summary, `+prior+`,
 (SELECT MAX(g.at) FROM hist_metric_gap g WHERE g.metric=d.metric AND g.host=d.host AND g.generation=d.generation AND g.at<=CAST(d.summary->>'$.last_at' AS INTEGER)), `+clocks+`
     FROM hist_day d WHERE metric=? AND day>=? AND day<?`, "day,host,generation,port_key", m, from, to, filter)
	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, storageError("query daily series", err)
	}
	defer rows.Close()
	// Selection by historical name or labels can exclude almost all of a
	// fleet. Keep only matching buckets in the returned slice.
	out := []history.DailyMetric{}
	for rows.Next() {
		var raw, baseline []byte
		var x dayBucket
		var interrupted, observed sql.NullInt64
		var observations int
		if err := rows.Scan(&raw, &baseline, &interrupted, &observed, &observations); err != nil {
			return nil, storageError("read daily series", err)
		}
		if err := json.Unmarshal(raw, &x); err != nil {
			return nil, storageError("decode daily series", err)
		}
		var prev dayRun
		if baseline != nil {
			if err := json.Unmarshal(baseline, &prev); err != nil {
				return nil, storageError("decode metric baseline", err)
			}
		}
		if interruptedSince(prev.LastAt, interrupted, observed) {
			prev = dayRun{}
		}
		value, err := x.selected(filter, prev)
		if err != nil {
			return nil, err
		}
		// A sealed bucket cannot be split after raw samples expire. Keep
		// count/min/max but withhold any interval crossing missing evidence.
		if observations > x.Clocked || interrupted.Valid && interrupted.Int64 >= x.Day.UnixNano() {
			value.Interrupted = true
			value.Growth, value.Intervals, value.ElapsedSeconds, value.PerHour, value.Resets = "", 0, 0, nil, 0
		}
		// A mixed or unknown averaging period cannot support a daily rate mean.
		if m.Windowed() && value.Count > 1 && value.WindowSeconds <= 0 {
			value.Interrupted, value.Mean = true, nil
		}
		if value.Count > 0 {
			out = append(out, value)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, storageError("iterate daily series", err)
	}
	return out, nil
}

// selected joins adjacent matching runs only. A nonmatching run breaks the
// counter baseline, even if the device returns to the selected site that day.
func (b *dayBucket) selected(filter history.MetricFilter, previous dayRun) (history.DailyMetric, error) {
	var result history.DailyMetric
	if previous.Count > 0 {
		ok, err := matchesMetric(filter, previous.Identity, previous.Device)
		if err != nil {
			return result, err
		}
		if !ok {
			previous = dayRun{}
		}
	}
	for _, run := range append(b.Earlier, b.dayRun) {
		match, err := matchesMetric(filter, run.Identity, run.Device)
		if err != nil {
			return result, err
		}
		if !match {
			previous = dayRun{}
			continue
		}
		if previous.Count > 0 && run.Metric.Counter() {
			increment(&run.DailyMetric, previous.Last, run.First, stamp(run.FirstAt).Sub(stamp(previous.LastAt)), run.FirstClear)
		}
		result = mergeRuns(result, run.DailyMetric)
		previous = run
	}
	if result.ElapsedSeconds > 0 && result.Metric.Counter() {
		var n big.Int
		n.SetString(result.Growth, 10)
		growth, _ := n.Float64()
		rate := growth / (result.ElapsedSeconds / 3600)
		result.PerHour = &rate
	}
	return result, nil
}

func mergeRuns(a, b history.DailyMetric) history.DailyMetric {
	if a.Count == 0 {
		return b
	}
	if b.Metric.Counter() {
		if counter(a.Min) < counter(b.Min) {
			b.Min = a.Min
		}
		if counter(a.Max) > counter(b.Max) {
			b.Max = a.Max
		}
		if a.Growth != "" {
			var old, total big.Int
			old.SetString(a.Growth, 10)
			total.SetString(b.Growth, 10)
			b.Growth = total.Add(&total, &old).String()
		}
		b.Intervals += a.Intervals
		b.Resets += a.Resets
		b.ElapsedSeconds += a.ElapsedSeconds
	} else {
		if !b.Metric.WindowsComparable(a.WindowSeconds, b.WindowSeconds) {
			b.WindowSeconds, b.Interrupted = 0, true
		}
		minA, _ := a.Min.Float64()
		minB, _ := b.Min.Float64()
		maxA, _ := a.Max.Float64()
		maxB, _ := b.Max.Float64()
		if minA < minB {
			b.Min = a.Min
		}
		if maxA > maxB {
			b.Max = a.Max
		}
		if a.Mean != nil && b.Mean != nil {
			mean := (*a.Mean*float64(a.Count) + *b.Mean*float64(b.Count)) / float64(a.Count+b.Count)
			b.Mean = &mean
		}
	}
	b.Count += a.Count
	return b
}
