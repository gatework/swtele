package workflow

import (
	"math"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func measurementGaugeView(batch string, minute int) (*View, *swtele.Device) {
	v, d := measurementView(batch, minute, 0)
	for _, dim := range []evidence.Dimension{swtele.DimRates, swtele.DimInterfaces, swtele.DimOptics, swtele.DimCPU, swtele.DimMemory, swtele.DimEnvironment} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	d.System.CPU = []swtele.CPULoad{{Min5: swtele.Some(10.0)}, {Min5: swtele.Some(20.0)}}
	d.System.Memory = []swtele.MemoryUsage{{FreeRatio: swtele.Some(30.0)}}
	d.System.Sensors = []swtele.Sensor{{Value: swtele.Some(39.0)}, {Value: swtele.Some(42.0)}}
	p := d.Interfaces.Get(measurePort)
	p.Speed = swtele.Some[uint64](1000)
	p.Rates = swtele.Rates{Window: time.Minute, InBps: swtele.Some(100.0), OutBps: swtele.Some(500.0)}
	p.Optics = &swtele.Transceiver{Present: true, DOM: swtele.DOMSupported}
	p.Optics.EnsureLane(1).RxPower.Value = swtele.Some(-2.0)
	p.Optics.EnsureLane(2).RxPower.Value = swtele.Some(-12.0)
	p.Counters.In.Errors, p.Counters.Out.Errors = swtele.Some[uint64](1), swtele.Some[uint64](2)
	p.Counters.In.Discards, p.Counters.Out.Discards = swtele.Some[uint64](3), swtele.Some[uint64](4)
	p.Counters.Giants, p.Counters.Runts = swtele.Some[uint64](5), swtele.Some[uint64](6)
	return v, d
}

func TestMeasurementMetrics(t *testing.T) {
	t.Parallel()
	v, d := measurementGaugeView("read", 1)
	gauges := map[string]float64{"in_bps": 100, "out_bps": 500, "util": 50, "rx": -12, "cpu": 20, "mem": 70, "temp": 42}
	counters := map[string]uint64{"crc": 0, "errors": 1, "output_errors": 2, "in_discards": 3, "discards": 4, "giants": 5, "runts": 6}
	names := MeasurementMetrics()
	if len(names) != len(counters)+len(gauges) {
		t.Fatalf("untested metrics: %v", names)
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			port := measurePort
			if !MeasurementNeedsPort(name) {
				port = ""
			}
			m := v.Measurement(d, port, name, nil)
			s := m.Current
			if m.Status != "observed" || m.Unit == "" || s.Gap != "" || s.Dimension != MeasurementDimension(name) || s.Port != port {
				t.Fatalf("invalid value: %+v", m)
			}
			if want, ok := gauges[name]; ok {
				if s.Gauge == nil || *s.Gauge != want || s.Counter != nil {
					t.Error(s)
				}
			} else if val, ok := counters[name]; !ok || s.Counter == nil || *s.Counter != val || s.Gauge != nil {
				t.Error(s)
			}
		})
	}
}

func TestMeasurementGaugeComparison(t *testing.T) {
	t.Parallel()
	before, old := measurementGaugeView("initial", 1)
	after, d := measurementGaugeView("now", 3)
	p := d.Interfaces.Get(measurePort)
	p.Rates.InBps = swtele.Some(0.0)
	m := after.Measurement(d, measurePort, "in_bps", before)
	if m.ResultStatus() != "ok" || m.Change == nil || *m.Change != -100 || m.Current.WindowSeconds != 60 || m.Reset {
		t.Fatalf("rate drop mistaken for counter reset: %+v", m)
	}
	p.Rates.Window = time.Second
	m = after.Measurement(d, measurePort, "in_bps", before)
	if m.ResultStatus() != "partial" || m.Change != nil || m.Current.Gauge == nil || m.Previous.Gauge == nil {
		t.Fatalf("compared different rate windows: %+v", m)
	}
	old.Interfaces.Get(measurePort).Optics.Inventory.Serial = "old"
	p.Optics.Inventory.Serial = "new"
	if m := after.Measurement(d, measurePort, "rx", before); m.Status != "target_changed" || m.Change != nil {
		t.Fatalf("compared different optical modules: %+v", m)
	}
	p.Optics.DOM = swtele.DOMUnsupported
	if m := after.Measurement(d, measurePort, "rx", nil); m.Current.Gauge != nil || m.ResultStatus() != "partial" {
		t.Fatalf("used placeholder optical values: %+v", m)
	}
	d.Collect(swtele.DimInterfaces, old.Observed)
	if m := after.Measurement(d, measurePort, "util", nil); m.Current.Gauge != nil || m.Current.Gap != "interface_evidence_missing" {
		t.Fatalf("inherited speed trusted: %+v", m)
	}
	p.Rates.OutBps = swtele.Some(math.Inf(1))
	if m := after.Measurement(d, measurePort, "out_bps", nil); m.Current.Gauge != nil || m.Current.Gap != "invalid_value" {
		t.Fatalf("nonfinite JSON number: %+v", m)
	}
}

func TestMeasurementUtilizationIgnoresInheritedShutdown(t *testing.T) {
	t.Parallel()
	v, d := measurementGaugeView("active", 5)
	i := d.Interfaces.Get(measurePort)
	i.Admin = swtele.StateUp
	d.Config = &swtele.DeviceConfig{At: d.Observed.Add(-time.Hour), Ports: map[string]*swtele.PortConfig{
		measurePort: {Shutdown: swtele.Some(true)},
	}}
	m := v.Measurement(d, measurePort, "util", nil)
	if m.Status != "observed" || m.Current.Gauge == nil || *m.Current.Gauge != 50 {
		t.Fatalf("inherited intent hid active traffic: %+v", m)
	}
	i.Admin = swtele.StateDown
	if m := v.Measurement(d, measurePort, "util", nil); m.Current.Gauge != nil {
		t.Fatalf("administratively disabled port reported utilization: %+v", m)
	}
}
