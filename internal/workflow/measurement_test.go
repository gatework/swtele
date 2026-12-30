package workflow

import (
	"encoding/json"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

const measurePort = "GigabitEthernet1/0/1"

func measurementView(batch string, minute int, crc uint64) (*View, *swtele.Device) {
	at := time.Date(2026, 1, 2, 0, minute, 0, 0, time.UTC)
	d := swtele.New(device.Device{ID: "core", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}, at)
	d.Observe(swtele.DimCounters, evidence.StatusComplete)
	d.Collect(swtele.DimCounters, at)
	p := d.Interfaces.Ensure(measurePort)
	p.Kind, p.Oper, p.Counters.CRC = swtele.KindPhysical, swtele.StateUp, swtele.Some(crc)
	m := ledger.Manifest{Batch: batch, At: at.Add(time.Minute), Devices: []string{d.Identity.Mgmt.String()}, ObservationSkew: time.Minute}
	return &View{Ledger: ledger.New(batch, m.At, []*swtele.Device{d}), Manifest: m}, d
}

func TestMeasurementCounter(t *testing.T) {
	t.Parallel()
	first, _ := measurementView("initial", 0, 3)
	next, d := measurementView("second", 5, 13)
	m := next.Measurement(d, "GE1/0/1", "crc", first)
	if m.Status != "compared" || m.ResultStatus() != "ok" || m.ElapsedSeconds != 300 || m.Comparison != "endpoints" ||
		m.Previous.Batch != "initial" || m.Current.Batch != "second" || m.Current.Port != measurePort ||
		m.Current.DeviceKey != swtele.ObservationKey(d.Identity) || *m.Previous.Counter != 3 || *m.Current.Counter != 13 || *m.Delta != 10 {
		t.Fatalf("unusable paired readings: %+v", m)
	}
	// A measured zero and a missing reading are different even on a quiet port.
	zero, z := measurementView("third", 10, 0)
	if m := zero.Measurement(z, measurePort, "crc", next); !m.Reset || m.Delta != nil || m.ResultStatus() != "partial" || m.Status != "reset" {
		t.Fatalf("lower counter must not prove recovery: %+v", m)
	}
	quiet, q := measurementView("fourth", 15, 0)
	if m := quiet.Measurement(q, measurePort, "crc", zero); m.Status != "compared" || *m.Current.Counter != 0 || *m.Delta != 0 {
		t.Fatalf("lost measured zero: %+v", m)
	}
	maximum, big := measurementView("fifth", 20, math.MaxUint64)
	m = maximum.Measurement(big, measurePort, "crc", quiet)
	raw, err := json.Marshal(m)
	if err != nil || strings.Count(string(raw), "18446744073709551615") != 4 || *m.Delta != math.MaxUint64 {
		t.Fatalf("large counter precision: %s %v", raw, err)
	}
}

func TestMeasurementMissing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*View, *swtele.Device)
		gap  string
	}{
		{"absent", func(_ *View, d *swtele.Device) { d.Interfaces.Get(measurePort).Counters.CRC = swtele.Opt[uint64]{} }, "value_missing"},
		{"incomplete", func(_ *View, d *swtele.Device) { d.Observe(swtele.DimCounters, evidence.StatusPartial) }, "partial"},
		{"missing clock", func(_ *View, d *swtele.Device) { delete(d.Collected, swtele.DimCounters) }, "missing_time"},
		{"host excluded", func(v *View, _ *swtele.Device) {
			v.Manifest.Refreshed = &ledger.Refreshed{Hosts: []string{"192.0.2.2"}}
		}, "out_of_scope"},
		{"host failed", func(v *View, _ *swtele.Device) { v.Manifest.Failed = v.Manifest.Devices }, "observation_failed"},
		{"dimension excluded", func(v *View, _ *swtele.Device) {
			v.Manifest.Refreshed = &ledger.Refreshed{Hosts: v.Manifest.Devices, Dims: []evidence.Dimension{swtele.DimCPU}}
		}, "not_requested"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v, d := measurementView("partial", 5, 20)
			v.Manifest.CollectionID = "newer-unrelated"
			tc.edit(v, d)
			m := v.Measurement(d, measurePort, "crc", nil)
			if m.Current.CollectionID != "" || m.Current.Counter != nil || m.ResultStatus() != "partial" || !slices.Contains(m.Gaps, tc.gap) {
				t.Fatalf("invented evidence: %+v", m)
			}
		})
	}
}

func TestMeasurementComparisonGaps(t *testing.T) {
	t.Parallel()
	first, old := measurementView("early", 0, 4)
	next, d := measurementView("later", 8, 10)
	d.Collect(swtele.DimCounters, old.Observed)
	m := next.Measurement(d, measurePort, "crc", first)
	if m.Delta != nil || m.ResultStatus() != "partial" || !slices.Contains(m.Gaps, "time_not_advanced") {
		t.Fatal(m)
	}
	old.Identity.ID = "decommissioned"
	m = next.Measurement(d, measurePort, "crc", first)
	if m.Status != "target_changed" || m.Previous != nil || m.Delta != nil {
		t.Fatalf("compared a replacement: %+v", m)
	}
	old.Identity.ID = d.Identity.ID
	old.Observe(swtele.DimCounters, evidence.StatusFailed)
	m = next.Measurement(d, measurePort, "crc", first)
	if m.Current.Counter == nil || m.ResultStatus() != "partial" || m.Delta != nil || !slices.Contains(m.Gaps, "previous_failed") {
		t.Fatal(m)
	}
}

func measurementWitness(v *View, d *swtele.Device, src cache.Source) {
	proof := cache.SummarizeCommands(swtele.DimCounters, []cache.CommandReceipt{{
		Command: "PRIVATE_COMMAND", Digest: evidence.DigestString("anything"), Source: src,
		ObservedAt: d.Observed, CollectionID: "not-an-environment-id",
	}})
	d.ObserveAcquisition(proof)
	v.Manifest.Receipts = []cache.Receipt{{Device: d.Identity, BatchStored: true, Source: src, Dimensions: []cache.DimensionReceipt{proof}}}
	v.Manifest.CollectionID = "public-" + v.Ledger.Batch
}

func TestMeasurementCollection(t *testing.T) {
	t.Parallel()
	prior, old := measurementView("prior", 2, 3)
	measurementWitness(prior, old, cache.SourceReused)
	v, d := measurementView("latest", 7, 13)
	measurementWitness(v, d, cache.SourceCollected)
	m := v.Measurement(d, measurePort, "crc", prior)
	raw, err := json.Marshal(m)
	if err != nil || m.Current.CollectionID != "public-latest" || m.Previous.CollectionID != "" || m.Previous.Source != "reused" ||
		m.Status != "compared" || m.ElapsedSeconds != 300 || strings.Contains(string(raw), "PRIVATE_COMMAND") || strings.Contains(string(raw), "not-an-environment-id") {
		t.Fatalf("wrong evidence for sample: %s %v", raw, err)
	}
	measurementWitness(v, d, cache.SourceReused)
	m = v.Measurement(d, measurePort, "crc", prior)
	if m.Current.Source != "reused" || m.Current.CollectionID != "" || m.Delta != nil || m.ResultStatus() != "partial" {
		t.Fatalf("reuse attributed to new collection: %+v", m)
	}
	measurementWitness(v, d, cache.SourceCollected)
	v.Manifest.Receipts[0].Dimensions[0].Commands[0].Digest = evidence.DigestString("other")
	m = v.Measurement(d, measurePort, "crc", nil)
	if m.Current.CollectionID != "" || m.Current.Gap != "receipt_mismatch" || m.Current.Counter != nil {
		t.Fatalf("unverified source: %+v", m)
	}
}

func TestMeasurementInheritedWitness(t *testing.T) {
	t.Parallel()
	prior, old := measurementView("prior", 2, 3)
	measurementWitness(prior, old, cache.SourceCollected)
	v, d := measurementView("later", 2, 3)
	measurementWitness(v, d, cache.SourceReused)
	v.Manifest.At = prior.Manifest.At.Add(time.Minute)
	v.Ledger = ledger.New(v.Manifest.Batch, v.Manifest.At, []*swtele.Device{d})
	m := v.Measurement(d, measurePort, "crc", prior)
	if m.Current.CollectionID != "public-prior" || m.Current.Source != "reused" || m.Delta != nil || m.ResultStatus() != "partial" {
		t.Fatalf("missing reuse provenance: %+v", m)
	}
	v.Manifest.Receipts[0].Dimensions[0].Commands[0].Digest = evidence.DigestString("other")
	if m := v.Measurement(d, measurePort, "crc", prior); m.Current.CollectionID != "" || m.Current.Gap != "receipt_mismatch" {
		t.Fatalf("conflicting command provenances: %+v", m)
	}
	v.Manifest.Receipts = nil
	v.Manifest.Parent = prior.Manifest.Batch
	v.Manifest.Refreshed = &ledger.Refreshed{Hosts: []string{"192.0.2.2"}}
	m = v.Measurement(d, measurePort, "crc", prior)
	if m.Current.CollectionID != "public-prior" || m.Current.Source != "stored" || m.Current.Counter != nil ||
		!m.Current.ObservedAt.Equal(old.Observed) || m.Current.Gap != "out_of_scope" || m.ResultStatus() != "partial" {
		t.Fatalf("scoped refresh confused with observation: %+v", m)
	}
	d.Acquisition[swtele.DimCounters].Commands[0].Digest = evidence.DigestString("other")
	if m := v.Measurement(d, measurePort, "crc", prior); m.Current.CollectionID != "" {
		t.Fatalf("parent alone cannot identify the measurement: %+v", m)
	}
}

func TestMeasurementDeviceIdentity(t *testing.T) {
	t.Parallel()
	prior, old := measurementView("prior", 2, 3)
	v, d := measurementView("later", 7, 13)
	if m := v.Measurement(old, measurePort, "crc", prior); m.Current.Gap != "identity_mismatch" || m.Current.Counter != nil {
		t.Fatalf("accepted device from another ledger: %+v", m)
	}
	d.System.Serial, old.System.Serial = "NEW_SERIAL", "OLD_SERIAL"
	for _, dev := range []*swtele.Device{d, old} {
		dev.Observe(swtele.DimVersion, evidence.StatusComplete)
		dev.Collect(swtele.DimVersion, dev.Observed)
	}
	m := v.Measurement(d, measurePort, "crc", prior)
	raw, err := json.Marshal(m)
	if err != nil || m.Status != "target_changed" || m.Previous != nil || m.Delta != nil || strings.Contains(string(raw), "SERIAL") {
		t.Fatalf("hardware replacement: %s %v", raw, err)
	}
}

func TestMeasurementExplicitClear(t *testing.T) {
	t.Parallel()
	prior, _ := measurementView("prior", 2, 3)
	v, d := measurementView("later", 7, 13)
	c := &d.Interfaces.Get(measurePort).Counters
	c.SinceClear = swtele.Some(time.Minute)
	m := v.Measurement(d, measurePort, "crc", prior)
	if m.Status != "reset" || !m.Reset || m.Delta != nil || m.ResultStatus() != "partial" ||
		m.ElapsedSeconds != 300 || m.Current.SinceClearSeconds == nil || *m.Current.SinceClearSeconds != 60 || *m.Current.Counter != 13 || !slices.Contains(m.Gaps, "counter_reset") {
		t.Fatalf("a higher counter can still have been cleared: %+v", m)
	}
	c.SinceClear = swtele.Some(time.Hour)
	if m := v.Measurement(d, measurePort, "crc", prior); m.Reset || m.Delta == nil || *m.Delta != 10 {
		t.Fatalf("cleared before the baseline: %+v", m)
	}
}

func TestMeasurementSourceAdmission(t *testing.T) {
	t.Parallel()
	v, d := measurementView("read", 2, 0)
	measurementWitness(v, d, cache.SourceCollected)
	v.Manifest.Receipts[0].BatchStored = false
	m := v.Measurement(d, measurePort, "crc", nil)
	if m.Current.CollectionID != "" || m.Current.Counter == nil || m.ResultStatus() != "ok" {
		t.Fatalf("unretained capture linked: %+v", m)
	}
	v.Manifest.Receipts[0].BatchStored = true
	v.Manifest.Receipts[0].Dimensions[0].ObservedAt = d.Observed.Add(time.Minute)
	m = v.Measurement(d, measurePort, "crc", nil)
	if m.Current.Counter != nil || m.Current.CollectionID != "" || m.Current.Gap != "receipt_time_mismatch" {
		t.Fatalf("mismatched observation clock: %+v", m)
	}
	v.Manifest.Receipts = nil
	d.Acquisition[swtele.DimCounters].Commands[0].Source = cache.SourceFallback
	if m := v.Measurement(d, measurePort, "crc", nil); m.Current.Counter != nil || m.Current.Gap != "evidence_unavailable" {
		t.Fatalf("fallback admitted: %+v", m)
	}
}
