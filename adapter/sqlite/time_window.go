package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/gatework/netops/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

// Both selector forms refer to the identity saved alongside the metric.
func matchesMetric(f workflow.MetricFilter, body []byte, name string) (bool, error) {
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
func metricQuery(query, order string, m metrics.Metric, from, to time.Time, filter workflow.MetricFilter) (string, []any) {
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
	return query + " ORDER BY " + order, args
}

// Samples returns exact, ordered sample series by observation time. The first
// point of each requested interval carries no inferred counter growth.
func (h *History) Samples(ctx context.Context, m metrics.Metric, from, to time.Time, filter workflow.MetricFilter) ([]metrics.Series, error) {
	query, args := metricQuery(`SELECT host,generation,name,port_key,port,batch,sampled,value,i.identity FROM hist_sample s JOIN hist_identity i ON i.id=s.identity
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
		var host, generation, name, key, port, batch, v string
		var at int64
		var ident []byte
		if err := rows.Scan(&host, &generation, &name, &key, &port, &batch, &at, &v, &ident); err != nil {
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
		if gap || len(out) == 0 || out[len(out)-1].Mgmt != host || out[len(out)-1].DeviceID != generation || oldKey != key {
			out = append(out, metrics.Series{DeviceID: generation, Metric: m, Mgmt: host, Device: name, Port: port})
			oldKey = key
			gap = false
		}
		s := &out[len(out)-1]
		p := metrics.Point{Batch: batch, At: stamp(at), Value: json.Number(v)}
		if n := len(s.Points); n > 0 && m.Counter() {
			prior := s.Points[n-1]
			elapsed := p.At.Sub(prior.At)
			p.CounterChange = swtele.CounterDelta(swtele.Some(counter(prior.Value)), swtele.Some(counter(p.Value)), elapsed)
			if p.Delta.OK {
				p.PerHour = swtele.Some(float64(p.Delta.V) / elapsed.Hours())
			}
		}
		s.Points = append(s.Points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: metric samples: %w", err)
	}
	return out, nil
}

// Daily returns UTC buckets and assigns the interval between consecutive
// buckets to the day on which the later observation was taken.
func (h *History) Daily(ctx context.Context, m metrics.Metric, from, to time.Time, filter workflow.MetricFilter) ([]workflow.DailyMetric, error) {
	query, args := metricQuery(`SELECT d.summary, coalesce((SELECT p.summary FROM hist_day p WHERE p.metric=d.metric AND p.host=d.host AND p.generation=d.generation AND p.port_key=d.port_key AND p.day<d.day ORDER BY p.day DESC LIMIT 1),d.carry)
     , i.identity FROM hist_day d JOIN hist_identity i ON i.id=d.identity WHERE metric=? AND day>=? AND day<?`, "day,host,generation,port_key", m, from, to, filter)
	rows, err := scanRows(ctx, h.db, func(r *sql.Rows) (workflow.DailyMetric, error) {
		var raw, prior, identity []byte
		var x dayBucket
		if err := r.Scan(&raw, &prior, &identity); err != nil {
			return x.DailyMetric, storageError("decode daily series", err)
		}
		if err := json.Unmarshal(raw, &x); err != nil {
			return x.DailyMetric, storageError("decode daily series", err)
		}
		match, err := matchesMetric(filter, identity, x.Device)
		if err != nil || !match {
			return workflow.DailyMetric{}, err
		}
		if m.Counter() && prior != nil {
			var prev dayBucket
			if err := json.Unmarshal(prior, &prev); err != nil {
				return x.DailyMetric, storageError("decode daily series", err)
			}
			increment(&x.DailyMetric, prev.Last, x.First, stamp(x.FirstAt).Sub(stamp(prev.LastAt)))
		}
		if x.ElapsedSeconds > 0 && m.Counter() {
			var n big.Int
			n.SetString(x.Growth, 10)
			growth, _ := n.Float64()
			rate := growth / (x.ElapsedSeconds / 3600)
			x.PerHour = &rate
		}
		return x.DailyMetric, nil
	}, query, args...)
	return slices.DeleteFunc(rows, func(x workflow.DailyMetric) bool { return x.Count == 0 }), err
}
