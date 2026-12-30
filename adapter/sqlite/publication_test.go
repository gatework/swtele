package sqlite_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func archiveForTest(t *testing.T) *sqlite.History {
	t.Helper()
	db, err := sqlite.OpenWriter(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h, err := sqlite.NewHistory(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func counterBatch(batch string, at time.Time, id device.Device, value uint64) history.Projection {
	d := swtele.New(id, at)
	d.Observe(swtele.DimCounters, evidence.StatusComplete)
	d.Collect(swtele.DimCounters, at)
	p := d.Interfaces.Ensure("GE1/0/1")
	p.Kind, p.Counters.CRC = swtele.KindPhysical, swtele.Some(value)
	m := ledger.Manifest{Batch: batch, At: at, Schema: swtele.Schema, Devices: []string{id.Mgmt.String()}}
	l := ledger.New(m.Batch, m.At, []*swtele.Device{d})
	return history.Projection{Ledger: l, Manifest: m, Snapshot: metrics.From(m.Batch, m.At, l.Devices())}
}

func TestPutRejectsConflictingPublicationAfterExpiry(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	first := counterBatch("a", at, id, 1)
	if err := h.Put(ctx, first); err != nil {
		t.Fatal(err)
	}
	for _, expired := range []bool{false, true} {
		if expired {
			if _, err := h.Prune(ctx, at.AddDate(1, 0, 0), history.DefaultRetention(), false); err != nil {
				t.Fatal(err)
			}
		}
		if err := h.Put(ctx, first); err != nil {
			t.Fatalf("replay after expiry=%v failed: %v", expired, err)
		}
		for _, other := range []history.Projection{
			counterBatch("a", at, id, 2),
			counterBatch("a", at.Add(time.Nanosecond), id, 1),
		} {
			if err := h.Put(ctx, other); !errors.Is(err, sqlite.ErrBatchConflict) {
				t.Fatalf("conflict after expiry=%v: %v", expired, err)
			}
		}
		b, ok, err := h.SelectBatch(ctx, "a", time.Time{})
		if err != nil || !ok || b.Detail == expired || !b.At.Equal(at) {
			t.Fatalf("publication after expiry=%v: %+v, %v", expired, b, err)
		}
	}
}

func TestMetricsKeepGenerationAndDisplayIDSeparate(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	at := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	identities := map[string]bool{}
	for _, tc := range []struct {
		batch, platform, view string
		offset                time.Duration
		value                 uint64
	}{
		{"first", "h3c", "a", 0, 5},
		{"other-view", "h3c", "b", 0, 50},
		{"other-platform", "cisco_ios", "a", 0, 500},
		{"next", "h3c", "a", time.Hour, 8},
	} {
		id.Platform = tc.platform
		id.Labels = map[string]string{"view": tc.view}
		identities[swtele.ObservationKey(id)] = true
		if err := h.Put(ctx, counterBatch(tc.batch, at.Add(tc.offset), id, tc.value)); err != nil {
			t.Fatal(err)
		}
	}
	series, err := h.Samples(ctx, metrics.CRC, time.Time{}, time.Time{}, history.MetricFilter{})
	if err != nil || len(series) != 3 {
		t.Fatalf("sampled generations: %+v, %v", series, err)
	}
	daily, err := h.Daily(ctx, metrics.CRC, time.Time{}, time.Time{}, history.MetricFilter{})
	if err != nil || len(daily) != 3 {
		t.Fatalf("daily generations: %+v, %v", daily, err)
	}
	for i, s := range series {
		d := daily[i]
		if !identities[s.DeviceKey] || d.DeviceKey != s.DeviceKey || s.DeviceID != "edge" || d.DeviceID != "edge" || len(s.Points) != d.Count || s.Points[0].Delta.OK {
			t.Fatalf("invalid observation identity: %+v, %+v", s, d)
		}
		delete(identities, s.DeviceKey)
		if s.DeviceKey == swtele.ObservationKey(id) {
			if len(s.Points) != 2 || s.Points[1].Delta.Or(0) != 3 || d.Growth != "3" || d.Intervals != 1 {
				t.Fatalf("lost within-generation growth: %+v, %+v", s, d)
			}
		} else if len(s.Points) != 1 || d.Intervals != 0 {
			t.Fatalf("counter crossed device boundary: %+v, %+v", s, d)
		}
	}
}

func TestPutChecksSuppliedDigestsAgainstActualLedger(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	if err := h.Put(ctx, history.Projection{}); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Fatalf("empty projection: %v", err)
	}
	at := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	original := counterBatch("a", at, id, 1)
	body, err := ledger.MarshalDevice(original.Ledger.ByMgmt(id.Mgmt))
	if err != nil {
		t.Fatal(err)
	}
	original.Manifest.DeviceDigests = map[string]evidence.Digest{id.Mgmt.String(): evidence.DigestOf(body)}
	altered := counterBatch("a", at, id, 2)
	altered.Manifest = original.Manifest
	if err := h.Put(ctx, altered); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Fatalf("accepted a substituted ledger on initial publication: %v", err)
	}
	if err := h.Put(ctx, original); err != nil {
		t.Fatal(err)
	}
	if err := h.Put(ctx, altered); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Fatalf("accepted a substituted ledger on replay: %v", err)
	}
}

func TestAddressTablesIncludeObservationIdentity(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := sqlite.OpenWriter(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h, err := sqlite.NewHistory(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	for _, view := range []string{"blue", "red"} {
		id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"view": view}}
		p := counterBatch(view, at, id, 1)
		d := p.Ledger.ByMgmt(id.Mgmt)
		d.Collect(swtele.DimARP, at)
		d.Observe(swtele.DimARP, evidence.StatusComplete)
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	var tables, devices int
	if err := db.QueryRowContext(ctx, "SELECT count(DISTINCT arp), count(DISTINCT t.device_id) FROM hist_member m JOIN hist_table t ON t.id=m.arp").Scan(&tables, &devices); err != nil || tables != 2 || devices != 1 {
		t.Fatalf("address generations %d, operator IDs %d: %v", tables, devices, err)
	}
}

func TestConfigPortChangePersistsAfterDetailExpiry(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	at := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	var prior delta.Batch
	for i, batch := range []string{"first", "next"} {
		p := counterBatch(batch, at.Add(time.Duration(i)*time.Hour), id, 1)
		d := p.Ledger.ByMgmt(id.Mgmt)
		collected := d.Observed.Add(-time.Minute)
		d.Observe(swtele.DimConfig, evidence.StatusComplete)
		d.Collect(swtele.DimConfig, collected)
		d.Config = &swtele.DeviceConfig{At: collected, TimeBasis: "observation", Source: ledger.ConfigSourceSnapshot,
			Ports: map[string]*swtele.PortConfig{"GE1/0/1": {
				Mode: swtele.ModeTrunk, Allowed: new(set.New(set.Range[int]{Min: 10 + i, Max: 20 + i})),
			}}}
		current := delta.Batch{Ledger: p.Ledger, Manifest: p.Manifest}
		if i > 0 {
			result := delta.Compare(prior, current, nil, nil)
			p.Previous, p.Changes, p.Gaps = result.From, result.Changes, result.Gaps
		}
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
		prior = current
	}
	expired, err := h.Prune(ctx, at.AddDate(0, 0, 40), history.DefaultRetention(), false)
	if err != nil || expired.Details != 2 || expired.Changes != 0 {
		t.Fatalf("detail expiry: %+v %v", expired, err)
	}
	rows, err := h.Changes(ctx, at, at.Add(2*time.Hour))
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	r := rows[0]
	if r.Kind != delta.ConfigPort || r.DeviceID != "edge" || r.Previous != "first" || r.Batch != "next" ||
		r.Port != swtele.InterfaceKey("GE1/0/1") || r.Field != "allowed" || r.Added != "21" || r.Removed != "10" ||
		r.Before != "10-20" || r.After != "11-21" || !r.BeforeAt.Equal(at.Add(-time.Minute)) || !r.AfterAt.Equal(at.Add(59*time.Minute)) {
		t.Fatalf("lost structured configuration history: %+v", r)
	}
}

func TestComparisonGapHistory(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	p := counterBatch("b", at, id, 2)
	p.Previous = "a"
	p.Gaps = []delta.Gap{{Batch: "a", Mgmt: id.Mgmt.String(), Dimension: swtele.DimInterfaces, Reason: "failed", Kind: delta.PortState}}
	if err := h.Put(ctx, p); err != nil {
		t.Fatal(err)
	}
	rows, err := h.Gaps(ctx, at, at.Add(time.Second))
	if err != nil || len(rows) != 1 || rows[0].Gap != p.Gaps[0] || rows[0].Batch != "b" {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	if c, err := h.Counts(ctx); err != nil || c.Gaps != 1 || c.Changes != 0 {
		t.Fatal(c, err)
	}
	for _, preview := range []bool{true, false} {
		c, err := h.Prune(ctx, at.AddDate(10, 0, 0), history.DefaultRetention(), preview)
		if err != nil || c.Gaps != 1 {
			t.Fatal(c, err)
		}
	}
	if c, err := h.Counts(ctx); err != nil || c.Gaps != 0 {
		t.Fatal(c, err)
	}
}

func TestArchivedCounterGap(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
	for _, i := range []int{0, 2, 1} {
		p := counterBatch([]string{"a", "b", "c"}[i], at.Add(time.Duration(i)*time.Hour), id, uint64(i+1))
		if i == 1 {
			d := p.Snapshot.Devices[id.Mgmt.String()]
			d.Coverage = d.Coverage.With(swtele.DimCounters, evidence.StatusFailed)
			p.Snapshot.Devices[id.Mgmt.String()] = d
			p.Ledger.Devices()[0].Observe(swtele.DimCounters, evidence.StatusFailed)
		}
		if err := h.Put(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	got, err := h.Samples(ctx, metrics.CRC, at, at.AddDate(0, 0, 1), history.MetricFilter{})
	if err != nil || len(got) != 1 || len(got[0].Points) != 2 || got[0].Growth() != 0 || !got[0].Points[1].AfterGap {
		t.Fatal(got, err)
	}
	daily, err := h.Daily(ctx, metrics.CRC, at, at.AddDate(0, 0, 1), history.MetricFilter{})
	if err != nil || len(daily) != 1 || daily[0].Count != 2 || !daily[0].Interrupted || daily[0].Growth != "" || daily[0].PerHour != nil {
		t.Fatal(daily, err)
	}
}

func TestPrunePreservesMetricInterruption(t *testing.T) {
	t.Parallel()
	for _, gap := range []string{"failed", "missing"} {
		t.Run(gap, func(t *testing.T) {
			t.Parallel()
			ctx, h := t.Context(), archiveForTest(t)
			day := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
			id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}
			for _, n := range []int{0, 2, 3, 1} {
				p := counterBatch([]string{"a", "b", "c", "d"}[n], day.Add(time.Duration(n*2-3)*time.Hour), id, uint64(n+1))
				d := p.Ledger.Devices()[0]
				if n == 1 {
					if gap == "failed" {
						d.Observe(swtele.DimCounters, evidence.StatusFailed)
					} else {
						d.Interfaces.Ensure("GE1/0/1").Counters.CRC = swtele.Opt[uint64]{}
					}
				}
				p.Snapshot = metrics.From(p.Manifest.Batch, p.Manifest.At, p.Ledger.Devices())
				if err := h.Put(ctx, p); err != nil {
					t.Fatal(err)
				}
			}
			got, err := h.Samples(ctx, metrics.CRC, time.Time{}, time.Time{}, history.MetricFilter{})
			if err != nil || len(got) != 1 || len(got[0].Points) != 3 || got[0].Growth() != 1 || !got[0].Points[1].AfterGap {
				t.Fatal(got, err)
			}
			policy := history.Retention{DetailDays: 2, SampleDays: 1, DailyDays: 2, EndpointDays: 2}
			check := func() {
				t.Helper()
				daily, err := h.Daily(ctx, metrics.CRC, day, day.AddDate(0, 0, 1), history.MetricFilter{})
				if err != nil || len(daily) != 1 || daily[0].Count != 2 || daily[0].Growth != "1" || daily[0].Intervals != 1 {
					t.Fatalf("bridged missing evidence: %+v, %v", daily, err)
				}
			}
			check()
			for _, days := range []int{1, 2, 2} {
				if _, err := h.Prune(ctx, day.AddDate(0, 0, days), policy, false); err != nil {
					t.Fatal(err)
				}
				check()
			}
			if err := h.Put(ctx, counterBatch("late", day.Add(-2*time.Hour), id, 2)); err != nil {
				t.Fatal(err)
			}
			check()
		})
	}
}
