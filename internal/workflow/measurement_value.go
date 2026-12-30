package workflow

import (
	"maps"
	"math"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
	"github.com/gatework/swtele/topology"
)

type measurementSpec struct {
	dimension evidence.Dimension
	unit      string
	metric    metrics.Metric
	device    func(*swtele.Device) (float64, bool)
	needsLink bool
}

// Share units, scope, counters and gauge calculations with snapshot trends.
var measurementSpecs = func() map[string]measurementSpec {
	specs := map[string]measurementSpec{}
	for _, m := range metrics.Metrics() {
		spec := measurementSpec{dimension: m.Dimension(), unit: m.Unit(), metric: m, needsLink: m == metrics.Rx || m == metrics.Util}
		if !m.PortLevel() {
			spec.device = m.ReadDevice
		}
		specs[string(m)] = spec
	}
	return specs
}()

// MeasurementMetrics lists the single-observation and comparison metrics.
func MeasurementMetrics() []string { return slices.Sorted(maps.Keys(measurementSpecs)) }

// MeasurementDimension returns the required dimension, or empty for unknown metrics.
func MeasurementDimension(metric string) evidence.Dimension {
	return measurementSpecs[metric].dimension
}

// MeasurementNeedsPort reports whether a metric requires one exact interface.
func MeasurementNeedsPort(metric string) bool {
	m, ok := measurementSpecs[metric]
	return ok && m.device == nil
}

func (x *MeasurementIndex) sample(d *swtele.Device, port string, spec measurementSpec) MeasurementSample {
	s := MeasurementSample{ObservationRef: x.Ref(d, port, spec.dimension)}
	switch {
	case spec.dimension == "":
		s.Gap = "unknown_metric"
	case (spec.device == nil) != (port != ""):
		s.Gap = "invalid_scope"
	case s.Gap != "":
		return s
	case spec.device != nil:
		s.setGauge(spec.device(d))
	default:
		s.readPort(x, d, spec)
	}
	return s
}

func (s *MeasurementSample) readPort(x *MeasurementIndex, d *swtele.Device, spec measurementSpec) {
	i := d.Interfaces.Get(s.Port)
	if i == nil {
		s.Gap = "port_missing"
		return
	}
	s.Port = i.Name
	counter, gauge := spec.metric.ReadPort(i)
	if spec.metric.Counter() {
		if v, ok := counter.Get(); ok {
			s.Counter, s.CounterText = &v, exactCounter(v)
			if age, ok := i.Counters.ClearAge().Get(); ok {
				s.SinceClearSeconds = new(age.Seconds())
			}
			s.NeverCleared = i.Counters.NeverCleared && !i.Counters.SinceClear.OK
		} else {
			s.Gap = "value_missing"
		}
		return
	}
	if spec.needsLink {
		link := x.Ref(d, i.Name, swtele.DimInterfaces)
		window := topology.Window{}.With(s.ObservedAt)
		if _, ok := window.Add(link.ObservedAt, x.view.Manifest.ObservationSkew); !ok || link.Gap != "" {
			s.Gap = "interface_evidence_missing"
			return
		}
	}
	if s.Dimension == swtele.DimRates && i.Rates.Window > 0 {
		s.WindowSeconds = i.Rates.Window.Seconds()
	}
	s.setGauge(gauge.Get())
}

func (s *MeasurementSample) setGauge(v float64, ok bool) {
	switch {
	case !ok:
		s.Gap = "value_missing"
	case math.IsNaN(v) || math.IsInf(v, 0) || s.Dimension == swtele.DimRates && v < 0:
		s.Gap = "invalid_value"
	default:
		s.Gauge = &v
	}
}
