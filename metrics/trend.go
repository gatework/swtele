package metrics

import (
	"cmp"
	"encoding/json"
	"math"
	"math/big"
	"slices"
	"strconv"
	"time"

	"github.com/gatework/swtele"
)

// Point holds one observation. Value keeps the original integer or decimal
// representation in JSON. A counter's first point and a reset have no delta.
type Point struct {
	swtele.CounterChange
	SinceClear    swtele.Opt[time.Duration] `json:"-"`
	WindowSeconds float64                   `json:"window_seconds,omitempty"`
	AfterGap      bool                      `json:"after_gap,omitempty"`
	Batch         string                    `json:"batch"`
	At            time.Time                 `json:"at"`
	Value         json.Number               `json:"value"`
	PerHour       swtele.Opt[float64]       `json:"per_hour,omitzero"`
}

// CompareCounter computes the change and rate using the sample's own
// clock. A clear can be visible even when the new total exceeds the old.
func (p *Point) CompareCounter(previous, current swtele.Opt[uint64], elapsed time.Duration) {
	p.CounterChange = swtele.CounterDelta(previous, current, elapsed)
	p.PerHour = swtele.Opt[float64]{}
	if !p.Delta.OK {
		return
	}
	if (swtele.Counters{SinceClear: p.SinceClear}).ClearedDuring(elapsed) {
		p.CounterChange = swtele.CounterChange{Reset: true}
		return
	}
	p.PerHour = swtele.Some(float64(p.Delta.V) / elapsed.Hours())
}

// Series is one device or port over the batches.
type Series struct {
	DeviceKey string  `json:"device_key,omitempty"`
	DeviceID  string  `json:"device_id,omitempty"`
	Mgmt      string  `json:"mgmt"`
	Device    string  `json:"device"`
	Port      string  `json:"port,omitempty"`
	Metric    Metric  `json:"metric"`
	Points    []Point `json:"points"`
}

// Growth returns the total measured counter growth as a float.
func (s Series) Growth() float64 {
	total, _ := s.TotalGrowth().Float64()
	return total
}

// TotalGrowth sums exact counter increases across resets. Their sum can
// exceed uint64 even though each individual counter fits.
func (s Series) TotalGrowth() *big.Int {
	sum := new(big.Int)
	var delta big.Int
	for _, p := range s.Points {
		if p.Delta.OK {
			sum.Add(sum, delta.SetUint64(p.Delta.V))
		}
	}
	return sum
}

// Growing counts the intervals in which a counter grew.
func (s Series) Growing() int {
	n := 0
	for _, p := range s.Points {
		if p.Delta.Or(0) > 0 {
			n++
		}
	}
	return n
}

// Sustained reports a counter that grew in every known interval, or a
// gauge that moved the bad way in every interval (receive power falling,
// the others rising), over at least two intervals.
func (s Series) Sustained() bool {
	if len(s.Points) < 3 {
		return false
	}
	for n := 1; n < len(s.Points); n++ {
		p, q := s.Points[n-1], s.Points[n]
		if q.AfterGap || !s.Metric.WindowsComparable(p.WindowSeconds, q.WindowSeconds) {
			return false
		}
		switch {
		case s.Metric.Counter():
			if q.Delta.Or(0) == 0 {
				return false
			}
		case s.Metric == Rx:
			if number(q.Value) >= number(p.Value) {
				return false
			}
		case number(q.Value) <= number(p.Value):
			return false
		}
	}
	return true
}

// Change is the last value minus the first. Counters are subtracted as
// integers before the difference is converted to float64.
func (s Series) Change() float64 {
	if len(s.Points) == 0 {
		return 0
	}
	first, last := s.Points[0].Value, s.Points[len(s.Points)-1].Value
	if s.Metric.Counter() {
		before, _ := strconv.ParseUint(first.String(), 10, 64)
		after, _ := strconv.ParseUint(last.String(), 10, 64)
		if after < before {
			return -float64(before - after)
		}
		return float64(after - before)
	}
	return number(last) - number(first)
}

func number(n json.Number) float64 {
	v, _ := n.Float64() // Trend constructs numeric values from typed observations.
	return v
}

type timedSample struct {
	batch, mgmt string
	device      Device
	at          time.Time
}

// ObservationTime returns the clock of the requested measurement dimension.
// A failed attempt interrupts older carried data at the publication time.
// Unrequested dimensions do not advance the series.
func (m Metric) ObservationTime(d Device, published time.Time) time.Time {
	def, ok := measurements[m]
	if !ok {
		return time.Time{}
	}
	at := d.Collected[def.dimension]
	if m.Interrupted(d) {
		if published.After(at) {
			return published
		}
	} else if !d.Coverage.Complete(def.dimension) {
		return time.Time{}
	}
	return at
}

func (m Metric) samples(snaps []Snapshot, keep map[string]bool) []timedSample {
	var samples []timedSample
	for _, s := range snaps {
		for mgmt, d := range s.Devices {
			at := m.ObservationTime(d, s.At)
			if at.IsZero() || keep != nil && !keep[mgmt] {
				continue
			}
			samples = append(samples, timedSample{batch: s.Batch, mgmt: mgmt, device: d, at: at})
		}
	}
	if len(snaps) > 1 {
		// An imported batch can contain older observations. Preserve publication
		// order only for ties, so replaying a sample keeps the original batch.
		slices.SortStableFunc(samples, func(a, b timedSample) int { return a.at.Compare(b.at) })
	}
	return samples
}

// Window carries query-local exclusions separately from persisted snapshots.
// Excluded is keyed by batch, then management address.
type Window struct {
	Snapshots []Snapshot
	Excluded  map[string]map[string]bool
}

// Trend builds series from snapshots in publication order. A nil address
// selection or port predicate accepts all devices or ports respectively.
func Trend(snaps []Snapshot, m Metric, keep map[string]bool, port func(string) bool) []Series {
	return Window{Snapshots: snaps}.Trend(m, keep, port)
}

// Trend splits series when a measured sample falls outside the historical selection.
func (w Window) Trend(m Metric, keep map[string]bool, port func(string) bool) []Series {
	by := map[seriesKey]*observations{}
	def, ok := measurements[m]
	if !ok {
		return nil
	}
	// A series is continuous only if its previous point came from the
	// previous observation of this dimension on this device generation.
	// One clock per host also covers a port that disappeared altogether.
	observed := map[seriesKey]time.Time{}
	for _, obs := range m.samples(w.Snapshots, keep) {
		d, mgmt := obs.device, obs.mgmt
		key := seriesKey{deviceKey: d.DeviceKey, mgmt: mgmt, id: cmp.Or(d.ID, mgmt)}
		gap := observed[key]
		observed[key] = obs.at
		if m.Interrupted(d) {
			continue
		}
		sample := Point{Batch: obs.batch, At: obs.at}
		excluded := w.Excluded[obs.batch][mgmt]
		if def.deviceGauge != nil {
			addPoint(by, key, d.Name, m, sample, gap, excluded, swtele.Opt[uint64]{}, def.deviceGauge(d))
			continue
		}
		for name, p := range d.Ports {
			if port != nil && !port(name) {
				continue
			}
			var counter swtele.Opt[uint64]
			var gauge swtele.Opt[float64]
			if def.counter != nil {
				counter = def.counter(p)
				sample.SinceClear = p.SinceClear
			} else {
				gauge = def.portGauge(p)
				if m.Windowed() {
					sample.WindowSeconds = p.Window.Seconds()
				}
			}
			key.port = name
			addPoint(by, key, d.Name, m, sample, gap, excluded, counter, gauge)
		}
	}
	out := make([]Series, 0, len(by))
	for _, history := range by {
		out = append(out, history.earlier...)
		if len(history.series.Points) != 0 {
			out = append(out, history.series)
		}
	}
	slices.SortFunc(out, func(a, b Series) int {
		return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(a.Mgmt, b.Mgmt), cmp.Compare(a.DeviceID, b.DeviceID), cmp.Compare(a.DeviceKey, b.DeviceKey), cmp.Compare(a.Port, b.Port), a.Points[0].At.Compare(b.Points[0].At))
	})
	return out
}

type seriesKey struct{ deviceKey, mgmt, port, id string }

type observations struct {
	series  Series
	earlier []Series
	seen    time.Time
	last    swtele.Opt[uint64]
}

func addPoint(by map[seriesKey]*observations, key seriesKey, device string, metric Metric, p Point, gap time.Time, excluded bool, counter swtele.Opt[uint64], gauge swtele.Opt[float64]) {
	if !counter.OK && (!gauge.OK || math.IsNaN(gauge.V) || math.IsInf(gauge.V, 0) || metric.Windowed() && gauge.V < 0) {
		return
	}
	portName := key.port
	key.port = swtele.InterfaceKey(portName)
	h := by[key]
	if h == nil {
		h = &observations{}
		by[key] = h
	}
	// Deduplicate before filtering. Replaying the same measurement with a
	// different label cannot add or remove a break in the original series.
	if !h.seen.IsZero() && !p.At.After(h.seen) {
		return
	}
	h.seen = p.At
	if excluded {
		if len(h.series.Points) > 0 {
			h.earlier = append(h.earlier, h.series)
			h.series = Series{}
			h.last = swtele.Opt[uint64]{}
		}
		return
	}
	if len(h.series.Points) == 0 {
		h.series = Series{DeviceKey: key.deviceKey, DeviceID: key.id, Mgmt: key.mgmt, Device: device, Port: portName, Metric: metric}
	}
	var elapsed time.Duration
	if n := len(h.series.Points); n > 0 {
		previous := h.series.Points[n-1]
		elapsed = p.At.Sub(previous.At)
		if gap.After(previous.At) || !metric.WindowsComparable(previous.WindowSeconds, p.WindowSeconds) {
			p.AfterGap = true
			h.last = swtele.Opt[uint64]{}
		}
	}
	if counter.OK {
		p.Value = json.Number(strconv.FormatUint(counter.V, 10))
		p.CompareCounter(h.last, counter, elapsed)
		h.last = counter
	} else {
		p.Value = json.Number(strconv.FormatFloat(gauge.V, 'g', -1, 64))
	}
	h.series.Points = append(h.series.Points, p)
}
