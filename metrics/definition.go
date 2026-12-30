package metrics

import (
	"fmt"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

// Metric names a trended number.
type Metric string

// Metrics: counters grow and are trended by their deltas; gauges are
// trended by value.
const (
	CRC          Metric = "crc"
	Errors       Metric = "errors"
	Discards     Metric = "discards"
	OutputErrors Metric = "output_errors"
	InDiscards   Metric = "in_discards"
	Giants       Metric = "giants"
	Runts        Metric = "runts"
	InBPS        Metric = "in_bps"
	OutBPS       Metric = "out_bps"
	Util         Metric = "util"
	Rx           Metric = "rx"
	CPU          Metric = "cpu"
	Memory       Metric = "mem"
	Temp         Metric = "temp"
)

// Metrics lists the known metrics.
func Metrics() []Metric {
	return []Metric{CRC, Errors, Discards, Util, Rx, CPU, Memory, Temp, OutputErrors, InDiscards, Giants, Runts, InBPS, OutBPS}
}

type measurement struct {
	dimension   evidence.Dimension
	unit, title string
	counter     func(Port) swtele.Opt[uint64]
	portGauge   func(Port) swtele.Opt[float64]
	deviceGauge func(Device) swtele.Opt[float64]
	readDevice  func(*swtele.Device) (float64, bool)
}

// Each metric reads its value and timestamp from the same dimension.
var measurements = map[Metric]measurement{
	CRC:          {dimension: swtele.DimCounters, unit: "packets", title: "CRC", counter: func(p Port) swtele.Opt[uint64] { return p.CRC }},
	Errors:       {dimension: swtele.DimCounters, unit: "packets", title: "输入错误", counter: func(p Port) swtele.Opt[uint64] { return p.InErrors }},
	Discards:     {dimension: swtele.DimCounters, unit: "packets", title: "出向丢弃", counter: func(p Port) swtele.Opt[uint64] { return p.OutDiscards }},
	OutputErrors: {dimension: swtele.DimCounters, unit: "packets", title: "输出错误", counter: func(p Port) swtele.Opt[uint64] { return p.OutErrors }},
	InDiscards:   {dimension: swtele.DimCounters, unit: "packets", title: "入向丢弃", counter: func(p Port) swtele.Opt[uint64] { return p.InDiscards }},
	Giants:       {dimension: swtele.DimCounters, unit: "packets", title: "超长帧", counter: func(p Port) swtele.Opt[uint64] { return p.Giants }},
	Runts:        {dimension: swtele.DimCounters, unit: "packets", title: "短帧", counter: func(p Port) swtele.Opt[uint64] { return p.Runts }},
	InBPS:        {dimension: swtele.DimRates, unit: "bit/s", title: "入向速率 bit/s", portGauge: func(p Port) swtele.Opt[float64] { return p.InBPS }},
	OutBPS:       {dimension: swtele.DimRates, unit: "bit/s", title: "出向速率 bit/s", portGauge: func(p Port) swtele.Opt[float64] { return p.OutBPS }},
	Util:         {dimension: swtele.DimRates, unit: "%", title: "利用率%", portGauge: func(p Port) swtele.Opt[float64] { return p.Util }},
	Rx:           {dimension: swtele.DimOptics, unit: "dBm", title: "收光 dBm", portGauge: func(p Port) swtele.Opt[float64] { return p.Rx }},
	CPU:          {dimension: swtele.DimCPU, unit: "%", title: "CPU%", readDevice: query.CPU, deviceGauge: func(d Device) swtele.Opt[float64] { return d.CPU }},
	Memory:       {dimension: swtele.DimMemory, unit: "%", title: "内存%", readDevice: query.Memory, deviceGauge: func(d Device) swtele.Opt[float64] { return d.Memory }},
	Temp:         {dimension: swtele.DimEnvironment, unit: "°C", title: "温度℃", readDevice: query.Temperature, deviceGauge: func(d Device) swtele.Opt[float64] { return d.Temp }},
}

// Dimension identifies the observation clock and required coverage.
func (m Metric) Dimension() evidence.Dimension { return measurements[m].dimension }

// Unit is the physical unit of a single observation.
func (m Metric) Unit() string { return measurements[m].unit }

// Title is the human-readable column heading.
func (m Metric) Title() string { return measurements[m].title }

// Windowed reports whether comparable readings require equal, known sampling windows.
func (m Metric) Windowed() bool { return m.Dimension() == swtele.DimRates }

// WindowsComparable applies the same sampling rule to live snapshots and
// archived observations. A legacy rate with no window remains a single value.
func (m Metric) WindowsComparable(previous, current float64) bool {
	return !m.Windowed() || previous > 0 && previous == current
}

// ReadDevice reads one device-level gauge from a model with verified coverage.
func (m Metric) ReadDevice(d *swtele.Device) (float64, bool) {
	if read := measurements[m].readDevice; read != nil {
		return read(d)
	}
	return 0, false
}

// ReadPort reads one port using the same field definitions as a snapshot.
// The caller verifies the observation's coverage and clock.
func (m Metric) ReadPort(i *swtele.Interface) (swtele.Opt[uint64], swtele.Opt[float64]) {
	var p Port
	def := measurements[m]
	switch def.dimension {
	case swtele.DimCounters:
		p.readCounters(i.Counters)
		return def.counter(p), swtele.Opt[float64]{}
	case swtele.DimRates:
		p.readRates(i)
		return swtele.Opt[uint64]{}, def.portGauge(p)
	case swtele.DimOptics:
		return swtele.Opt[uint64]{}, weakest(i)
	}
	return swtele.Opt[uint64]{}, swtele.Opt[float64]{}
}

// Interrupted reports an explicit failure or partial observation, independent
// of a timestamp carried by older evidence. An unrequested probe is neutral.
func (m Metric) Interrupted(d Device) bool {
	st := d.Coverage.Status(measurements[m].dimension)
	return st == evidence.StatusFailed || st == evidence.StatusPartial
}

// Counter reports whether m is a cumulative counter.
func (m Metric) Counter() bool { return measurements[m].counter != nil }

// PortLevel reports whether m is measured per port.
func (m Metric) PortLevel() bool {
	def, ok := measurements[m]
	return ok && def.deviceGauge == nil
}

// ParseMetric validates a metric name.
func ParseMetric(s string) (Metric, error) {
	m := Metric(s)
	if _, ok := measurements[m]; ok {
		return m, nil
	}
	return "", fmt.Errorf("metrics: unknown metric %q", s)
}
