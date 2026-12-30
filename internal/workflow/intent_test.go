package workflow

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func intentView(batch string, minute, id int) (*View, *swtele.Device) {
	v, d := measurementView(batch, minute, 0)
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAggregates, swtele.DimConfig} {
		d.Collect(dim, d.Observed)
		d.Observe(dim, evidence.StatusComplete)
	}
	allowed := set.New(set.Range[int]{Min: id, Max: id})
	i := d.Interfaces.Get(measurePort)
	i.Admin = swtele.StateUp
	i.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: swtele.Some(10), Allowed: &allowed}
	d.Config = &swtele.DeviceConfig{TimeBasis: "observed", Source: ledger.ConfigSourceSnapshot, At: d.Observed, Ports: map[string]*swtele.PortConfig{
		"GE1/0/1": {Desc: "PRIVATE", VRF: "PRIVATE", Mode: swtele.ModeTrunk, Shutdown: swtele.Some(false), PVID: swtele.Some(id), Allowed: &allowed},
	}}
	return v, d
}

func TestIntentPinnedObservations(t *testing.T) {
	t.Parallel()
	first, _ := intentView("first", 1, 10)
	current, d := intentView("later", 10, 20)
	r := current.Intent(d, measurePort, first)
	if r.ResultStatus() != "ok" || r.Status != "compared" || r.Previous == nil || r.Previous.Values.PVID != 10 || r.Current.Values.PVID != 20 || len(r.Changes) != 2 {
		t.Fatalf("missing change %+v", r)
	}
	drift := current.Drift(d, "GE1/0/1")
	if drift.Status != "drifted" || drift.ResultStatus() != "ok" || len(drift.Fields) != 5 || drift.Fields[1].Field != "pvid" || drift.Fields[1].State != swtele.ComparisonDrift {
		t.Fatalf("unexpected drift %+v", drift)
	}
	b, err := json.Marshal([]any{r, drift})
	if err != nil || strings.Contains(string(b), "PRIVATE") || strings.Contains(string(b), "192.0.2.") {
		t.Fatalf("unsafe evidence %s %v", b, err)
	}
}

func TestIntentUncertainEvidence(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		alter func(old, cur *swtele.Device)
		gap   string
	}{
		{"device replaced", func(a, b *swtele.Device) { a.Identity.ID = "other" }, "device_changed"},
		{"serial changed", func(a, b *swtele.Device) {
			a.System.Serial, b.System.Serial = "one", "two"
			a.Observe(swtele.DimVersion, evidence.StatusComplete)
			b.Observe(swtele.DimVersion, evidence.StatusComplete)
		}, "device_changed"},
		{"file time", func(a, b *swtele.Device) { b.Config.TimeBasis = "file_mtime" }, "config_time_unknown"},
		{"no clock", func(a, b *swtele.Device) { delete(b.Collected, swtele.DimConfig) }, "config_time_unknown"},
		{"unchanged time", func(a, b *swtele.Device) { b.Config.At, b.Collected[swtele.DimConfig] = a.Config.At, a.Config.At }, "config_time_not_advanced"},
		{"previous port missing", func(a, b *swtele.Device) { delete(a.Config.Ports, "GE1/0/1") }, "previous_config_port_missing"},
		{"invalid config", func(a, b *swtele.Device) { b.Observe(swtele.DimConfig, evidence.StatusPartial) }, "partial"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			first, a := intentView("first", 1, 10)
			current, b := intentView("later", 10, 20)
			tt.alter(a, b)
			r := current.Intent(b, measurePort, first)
			if r.ResultStatus() != "partial" || len(r.Changes) > 0 || !slices.Contains(r.Gaps, tt.gap) || tt.gap == "device_changed" && r.Previous != nil {
				t.Fatalf("bad comparison %+v", r)
			}
		})
	}
}

func TestDriftMissingEvidence(t *testing.T) {
	t.Parallel()
	v, d := intentView("current", 1, 10)
	d.Coverage = d.Coverage.With(swtele.DimAggregates, evidence.StatusNotRequested)
	if r := v.Drift(d, measurePort); r.Status != "unknown" || r.Fields[4].State != swtele.ComparisonUnknown || r.Fields[0].State != swtele.ComparisonMatch {
		t.Fatal(r)
	}
	d.Config.At = d.Observed.Add(-2 * time.Hour)
	d.Collected[swtele.DimConfig] = d.Config.At
	if r := v.Drift(d, measurePort); r.Status != "unknown" || r.Fields[0].Reason != "observation_skew" {
		t.Fatal(r)
	}
}

func BenchmarkPortIntent(b *testing.B) {
	first, _ := intentView("first", 1, 10)
	v, d := intentView("later", 10, 20)
	b.ReportAllocs()
	for b.Loop() {
		v.Intent(d, measurePort, first)
	}
}
