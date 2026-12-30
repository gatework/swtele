package workflow

import (
	"math"
	"strconv"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

// Measurement reports one observed value or a comparison of two fixed
// endpoints. Even a valid delta cannot prove continuity between the endpoints.
type Measurement struct {
	Metric         string             `json:"metric"`
	Unit           string             `json:"unit"`
	Status         string             `json:"status"`
	Current        MeasurementSample  `json:"current"`
	Previous       *MeasurementSample `json:"previous,omitempty"`
	Compare        string             `json:"compare,omitempty"`
	Comparison     string             `json:"comparison,omitempty"`
	ElapsedSeconds float64            `json:"elapsed_seconds,omitempty"`
	Delta          *uint64            `json:"delta,omitempty"`
	DeltaText      string             `json:"delta_text,omitempty"`
	Reset          bool               `json:"reset,omitempty"`
	Change         *float64           `json:"change,omitempty"`
	Gaps           []string           `json:"gaps,omitempty"`
}

// MeasurementSample preserves a measured zero. Decimal text protects large
// counters in clients that parse every JSON number as a floating-point value.
type MeasurementSample struct {
	ObservationRef
	Counter           *uint64  `json:"counter,omitempty"`
	CounterText       string   `json:"counter_text,omitempty"`
	Gauge             *float64 `json:"gauge,omitempty"`
	SinceClearSeconds *float64 `json:"since_clear_seconds,omitempty"`
	NeverCleared      bool     `json:"never_cleared,omitempty"`
	WindowSeconds     float64  `json:"window_seconds,omitempty"`
}

// ResultStatus keeps available samples visible when a comparison cannot be made.
func (m Measurement) ResultStatus() string {
	if m.Status == "observed" || m.Status == "compared" {
		return "ok"
	}
	return "partial"
}

// Measurement reads the selected device from this view and optionally compares
// its observation with that of the same inventory incarnation in before.
func (v *View) Measurement(d *swtele.Device, port, metric string, before *View) Measurement {
	return v.Measurements().Read(d, port, metric, before.Measurements())
}

// Read uses two previously indexed batches. Do not disclose readings for
// another incarnation that happened to occupy the same management address.
func (x *MeasurementIndex) Read(d *swtele.Device, port, metric string, before *MeasurementIndex) Measurement {
	spec := measurementSpecs[metric]
	m := Measurement{Metric: metric, Unit: spec.unit, Status: "incomplete"}
	m.Current = x.sample(d, port, spec)
	if m.Current.Gap != "" {
		m.Gaps = append(m.Gaps, m.Current.Gap)
	}
	if before == nil {
		if len(m.Gaps) == 0 {
			m.Status = "observed"
		}
		return m
	}
	m.Compare, m.Comparison = before.view.Ledger.Batch, "endpoints"
	if d == nil || x == nil || m.Current.Gap == "identity_mismatch" {
		return m
	}
	old := before.view.Ledger.ByMgmt(d.Identity.Mgmt)
	switch {
	case old == nil:
		m.Gaps = append(m.Gaps, "previous_device_missing")
		return m
	case !d.SameObservation(old.Identity) || x.hardwareChanged(d, before, old):
		m.Status, m.Gaps = "target_changed", append(m.Gaps, "device_changed")
		return m
	}
	p := before.sample(old, port, spec)
	m.Previous = &p
	newer := m.Compare != m.Current.Batch && x.view.Ledger.At.After(before.view.Ledger.At)
	if newer {
		x.inheritSource(&m.Current, &p, d, old)
	}
	if p.Gap != "" {
		m.Gaps = append(m.Gaps, "previous_"+p.Gap)
	}
	if len(m.Gaps) != 0 {
		return m
	}
	switch {
	case !newer:
		m.Gaps = []string{"batch_not_newer"}
	case m.Current.Source == string(cache.SourceReused):
		m.Gaps = []string{"reused_sample"}
	case d.SampleInterval(old, spec.dimension) <= 0:
		m.Gaps = []string{"time_not_advanced"}
	case spec.dimension == swtele.DimRates && (p.WindowSeconds <= 0 || p.WindowSeconds != m.Current.WindowSeconds):
		m.Gaps = []string{"rate_window_incomparable"}
	case spec.dimension == swtele.DimOptics && opticReplaced(old.Interfaces.Get(port), d.Interfaces.Get(port)):
		m.Status, m.Gaps = "target_changed", []string{"module_changed"}
	default:
		compareMeasurement(&m, d)
	}
	return m
}

// A conflicting serial from two observed versions vetoes comparison even
// if the inventory kept the same ID after a hardware replacement.
func (x *MeasurementIndex) hardwareChanged(d *swtele.Device, before *MeasurementIndex, old *swtele.Device) bool {
	return d.System.Serial != "" && old.System.Serial != "" && d.System.Serial != old.System.Serial &&
		x.observed.complete(d, swtele.DimVersion) && before.observed.complete(old, swtele.DimVersion)
}

func opticReplaced(a, b *swtele.Interface) bool {
	// Both gauges were read from present modules with usable diagnostics.
	return query.Swapped()(query.OpticRow{Prev: a.Optics, Optic: b.Optics})
}

func compareMeasurement(m *Measurement, d *swtele.Device) {
	now, prev := m.Current, m.Previous
	elapsed := now.ObservedAt.Sub(prev.ObservedAt)
	m.ElapsedSeconds = elapsed.Seconds()
	if now.Counter != nil {
		change := swtele.CounterDelta(swtele.Some(*prev.Counter), swtele.Some(*now.Counter), elapsed)
		if change.Reset || d.Interfaces.Get(now.Port).Counters.ClearedDuring(elapsed) {
			m.Reset, m.Status, m.Gaps = true, "reset", []string{"counter_reset"}
			return
		}
		m.Delta, m.DeltaText = &change.Delta.V, exactCounter(change.Delta.V)
	} else {
		change := *now.Gauge - *prev.Gauge
		if math.IsInf(change, 0) {
			m.Gaps = []string{"change_out_of_range"}
			return
		}
		m.Change = &change
	}
	m.Status = "compared"
}

func exactCounter(n uint64) string {
	if n >= 1<<53 {
		return strconv.FormatUint(n, 10)
	}
	return ""
}
