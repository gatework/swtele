package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/gatework/netops/evidence"
	nstore "github.com/gatework/netops/store"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

type metricRange struct {
	Offset int64           `json:"offset"`
	Length int64           `json:"length"`
	Digest evidence.Digest `json:"sha256"`
}
type metricIndex struct {
	Batch string                 `json:"batch"`
	At    time.Time              `json:"at"`
	Bytes int64                  `json:"bytes"`
	Hosts map[string]metricRange `json:"hosts"`
}

type metricsHeader struct {
	Schema int       `json:"schema"`
	Batch  string    `json:"batch"`
	At     time.Time `json:"at"`
}

func metricsPrefix(schema int, batch string, at time.Time) ([]byte, error) {
	b, err := json.Marshal(metricsHeader{schema, batch, at})
	if err != nil {
		return nil, fmt.Errorf("store: encode metrics header: %w", err)
	}
	return append(b[:len(b)-1], ",\"devices\":{"...), nil
}

// writeMetricFiles retains the released metrics document. Its optional offset index
// is published under the same lock. Readers of older schema-3 batches need no migration.
func writeMetricFiles(ctx context.Context, st *nstore.Store, prefix string, m metrics.Snapshot) error {
	head, err := metricsPrefix(m.Schema, m.Batch, m.At)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.Write(head)
	index := metricIndex{Batch: m.Batch, At: m.At, Hosts: make(map[string]metricRange, len(m.Devices))}
	for i, h := range slices.Sorted(maps.Keys(m.Devices)) {
		if _, err := netip.ParseAddr(h); err != nil {
			return fmt.Errorf("store: invalid metrics host %q: %w", h, err)
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		offset := buf.Len()
		key, _ := json.Marshal(h)
		buf.Write(key)
		buf.WriteByte(':')
		body, err := json.Marshal(m.Devices[h])
		if err != nil {
			return fmt.Errorf("store: encode host metrics: %w", err)
		}
		index.Hosts[h] = metricRange{int64(offset), int64(buf.Len() - offset + len(body)), evidence.DigestOf(body)}
		buf.Write(body)
	}
	buf.WriteString("}}\n")
	if buf.Len() > metricsLimit {
		return fmt.Errorf("store: metrics exceed the %d-byte read limit", metricsLimit)
	}
	index.Bytes = int64(buf.Len())
	// A failed replacement must leave at worst an unindexed, completely readable metrics file.
	if _, err := st.Write(ctx, prefix+"metrics.json", buf.Bytes()); err != nil {
		return err
	}
	b, err := json.Marshal(index)
	if err != nil {
		return fmt.Errorf("store: encode metrics index: %w", err)
	}
	_, err = st.Write(ctx, prefix+"metrics-index.json", b)
	return err
}

// MetricsFor reads the selected ranges of a committed batch. On old batches the
// released metrics document is authoritative. Missing metrics are derived in memory.
func (s *Store) MetricsFor(ctx context.Context, batch string, hosts map[string]bool) (metrics.Snapshot, error) {
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	defer lock.Close()
	return s.metricsForLocked(ctx, batch, hosts)
}

func (s *Store) metricsForLocked(ctx context.Context, batch string, hosts map[string]bool) (metrics.Snapshot, error) {
	if hosts == nil {
		return s.metricsLocked(ctx, batch)
	}
	mf, err := s.readManifest(ctx, batch)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	path := "ledger/" + batch + "/"
	b, err := s.root.Read(ctx, path+"metrics-index.json", manifestLimit)
	if err == nil {
		var idx metricIndex
		if json.Unmarshal(b, &idx) == nil {
			m, ok, err := s.indexedMetrics(ctx, path, idx, mf, hosts)
			if err != nil || ok {
				return m, err
			}
		}
	}
	// An unreadable or stale companion must not invalidate the committed metrics.
	// readMetrics checks the context and propagates errors from the authoritative data.
	m, err := s.readMetrics(ctx, batch)
	if errors.Is(err, ErrNoMetrics) {
		l, _, err := s.loadBatch(ctx, batch, &ledger.Selection{Hosts: hosts})
		if err != nil {
			return metrics.Snapshot{}, err
		}
		return metrics.From(batch, mf.At, l.Devices()), nil
	}
	if err == nil {
		maps.DeleteFunc(m.Devices, func(h string, _ metrics.Device) bool { return !hosts[h] })
	}
	return m, err
}

func (s *Store) indexedMetrics(ctx context.Context, prefix string, idx metricIndex, mf ledger.Manifest, hosts map[string]bool) (metrics.Snapshot, bool, error) {
	var empty metrics.Snapshot
	if idx.Batch != mf.Batch || !idx.At.Equal(mf.At) || idx.Hosts == nil {
		return empty, false, nil
	}
	path, err := s.root.Path(prefix + "metrics.json")
	if err != nil {
		return empty, false, err
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return empty, false, nil
	}
	if err != nil {
		return empty, false, fmt.Errorf("store: open metrics: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return empty, false, fmt.Errorf("store: stat metrics: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() != idx.Bytes || st.Size() > metricsLimit {
		return empty, false, nil
	}
	head, err := metricsPrefix(metrics.Schema, mf.Batch, mf.At)
	if err != nil {
		return empty, false, err
	}
	prefixBytes := make([]byte, len(head))
	if _, err := f.ReadAt(prefixBytes, 0); err != nil {
		return empty, false, nil
	}
	legacy := !bytes.Equal(prefixBytes, head)
	if legacy {
		head, err = metricsPrefix(2, mf.Batch, mf.At)
		if err != nil {
			return empty, false, err
		}
	}
	if !bytes.Equal(prefixBytes, head) {
		return empty, false, nil
	}
	m := metrics.Snapshot{Schema: metrics.Schema, Batch: mf.Batch, At: mf.At, Devices: map[string]metrics.Device{}}
	for host := range hosts {
		if err := ctx.Err(); err != nil {
			return empty, false, fmt.Errorf("store: read selected metrics: %w", err)
		}
		row, ok := idx.Hosts[host]
		if !ok {
			if _, present := mf.Index[host]; present {
				return empty, false, nil
			}
			continue
		}
		d, valid, err := readMetricRange(f, host, row, idx.Bytes)
		if err != nil || !valid {
			return empty, false, err
		}
		if legacy {
			d.ID = mf.Index[host].Identity.Normalize().ID
		}
		m.Devices[host] = d
	}
	return m, true, validateMetrics(m)
}

func readMetricRange(f *os.File, host string, row metricRange, size int64) (metrics.Device, bool, error) {
	if row.Offset < 0 || row.Length <= 0 || row.Length > size-row.Offset || !row.Digest.Valid() {
		return metrics.Device{}, false, nil
	}
	body := make([]byte, row.Length)
	if _, err := f.ReadAt(body, row.Offset); err != nil {
		return metrics.Device{}, false, fmt.Errorf("store: read metric range: %w", err)
	}
	key, _ := json.Marshal(host)
	value, ok := bytes.CutPrefix(body, append(key, ':'))
	if !ok {
		return metrics.Device{}, false, nil
	}
	body = value
	if evidence.DigestOf(body) != row.Digest {
		return metrics.Device{}, false, nil
	} // stale optional index after an interrupted update
	var d metrics.Device
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return metrics.Device{}, false, fmt.Errorf("store: decode selected metrics: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return metrics.Device{}, false, nil
	}
	return d, true, nil
}
