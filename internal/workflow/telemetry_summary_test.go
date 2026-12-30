package workflow

import (
	"encoding/json"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func TestTelemetrySummaryPopulationAndPaging(t *testing.T) {
	t.Parallel()
	v, d := measurementView("now", 5, 0)
	d.Identity.Name, d.Identity.Site, d.Identity.Role = "PRIVATE-NAME", "PRIVATE-SITE", "core"
	for n := 2; n <= 20; n++ {
		i := d.Interfaces.Ensure("GE1/0/" + strconv.Itoa(n))
		i.Kind = swtele.KindPhysical
		i.Counters.CRC = swtele.Some(uint64(n - 1))
	}
	d.Interfaces.Get("GE1/0/20").Counters.CRC = swtele.Some[uint64](math.MaxUint64)
	d.Interfaces.Ensure("GE1/0/22").Kind = swtele.KindAggregate
	d.Interfaces.Ensure("PRIVATE_NAME").Kind = swtele.KindPhysical
	d.Interfaces.Ensure("192.0.2.9").Kind = swtele.KindPhysical
	noData := device.Device{Mgmt: netip.MustParseAddr("192.0.2.2"), Site: d.Identity.Site, Role: d.Identity.Role}
	v.Manifest.Failed = []string{noData.Mgmt.String()}
	v.Manifest.Unavailable = map[string]device.Device{noData.Mgmt.String(): noData}
	w := EvidenceWindow{Now: v.Ledger.At, TTL: map[evidence.Dimension]time.Duration{swtele.DimCounters: time.Hour}}
	f := TelemetryFilter{SiteKey: SiteKey(d.Identity.Site), Role: "core"}
	r, err := v.SummarizeTelemetry(t.Context(), f, metrics.CRC, "", nil, w)
	if err != nil || r.Targets != 2 || r.Candidates != 23 || r.DeviceGaps["observation_failed"] != 1 || r.Gaps["value_missing"] != 1 || r.Gaps["unrecognized_port"] != 2 || r.Total != 20 || r.Observed != 20 || r.Fresh != 20 || r.ResultStatus() != "partial" {
		t.Fatalf("population: %+v %v", r, err)
	}
	if q := r.Distribution; q == nil || q.Min != 0 || q.P50 != 9 || q.P95 != 18 || q.Exact["max"] != "18446744073709551615" {
		t.Fatal(q)
	}
	r.SelectPage(0, 1)
	if len(r.Items) != 1 || r.Total != 20 || r.Items[0].CounterText != "18446744073709551615" || r.Items[0].NextActions[0].Arguments["device-key"] != swtele.ObservationKey(d.Identity) {
		t.Fatal(r)
	}
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), "PRIVATE") || strings.Contains(string(b), "192.0.2.") || strings.Contains(string(b), "target\"") {
		t.Fatal(string(b), err)
	}
	f.Role = "edge"
	empty, err := v.SummarizeTelemetry(t.Context(), f, metrics.CRC, "", nil, w)
	if err != nil || empty.Targets != 0 || empty.Distribution != nil || empty.ResultStatus() != "partial" || empty.Items == nil {
		t.Fatal(empty, err)
	}
}

func TestTelemetrySummaryEndpointsAndIdentity(t *testing.T) {
	t.Parallel()
	before, old := measurementView("old", 0, 3)
	now, current := measurementView("now", 5, 1)
	w := EvidenceWindow{Now: now.Ledger.At.Add(time.Hour), TTL: map[evidence.Dimension]time.Duration{swtele.DimCounters: time.Minute}}
	read := func(f TelemetryFilter) TelemetrySummary {
		t.Helper()
		r, err := now.SummarizeTelemetry(t.Context(), f, metrics.CRC, "GE1/0/1", before, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := read(TelemetryFilter{}); r.Gaps["counter_reset"] != 1 || r.Observed != 1 || r.Fresh != 0 || r.FreshnessGaps["stale"] != 1 || r.Total != 0 || r.Distribution != nil {
		t.Fatal(r)
	}
	current.Interfaces.Get(measurePort).Counters.CRC = swtele.Some[uint64](3)
	current.Identity.Site = "New"
	if r := read(TelemetryFilter{SiteKey: SiteKey("New")}); r.Gaps["previous_out_of_scope"] != 1 || r.Total != 0 {
		t.Fatal(r)
	}
	r := read(TelemetryFilter{})
	if r.Total != 1 || r.RankBy != "delta" || r.Items[0].Delta == nil || *r.Items[0].Delta != 0 || r.Items[0].Freshness != "stale" {
		t.Fatal(r)
	}
	old.Identity.ID = "changed"
	if r := read(TelemetryFilter{}); r.Gaps["device_changed"] != 1 || r.Total != 0 {
		t.Fatal(r)
	}
	now.Manifest.Refreshed = &ledger.Refreshed{Hosts: []string{"192.0.2.9"}}
	if r := read(TelemetryFilter{}); r.Targets != 1 || r.Total != 0 || r.DeviceGaps["device_missing"] != 1 {
		t.Fatal(r)
	}
}

func TestTelemetrySummaryRates(t *testing.T) {
	t.Parallel()
	before, old := measurementView("old", 0, 0)
	now, d := measurementView("now", 5, 0)
	for _, dev := range []*swtele.Device{old, d} {
		dev.Observe(swtele.DimRates, evidence.StatusComplete)
		dev.Collect(swtele.DimRates, dev.Observed)
		dev.Interfaces.Get(measurePort).Rates = swtele.Rates{Window: time.Minute, InBps: swtele.Some(10.)}
	}
	d.Interfaces.Get(measurePort).Rates.InBps = swtele.Some(0.)
	read := func() TelemetrySummary {
		t.Helper()
		r, err := now.SummarizeTelemetry(t.Context(), TelemetryFilter{}, metrics.InBPS, "", before, EvidenceWindow{Now: now.Ledger.At})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := read(); r.ResultStatus() != "ok" || r.Total != 1 || r.Distribution.Min != -10 || r.RankBy != "change" || r.Items[0].WindowSeconds != 60 || *r.Items[0].Gauge != 0 {
		t.Fatal(r)
	}
	old.Interfaces.Get(measurePort).Rates.Window = 5 * time.Minute
	if r := read(); r.Total != 0 || r.Gaps["rate_window_incomparable"] != 1 || r.Distribution != nil {
		t.Fatal(r)
	}
}
