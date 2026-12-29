package metrics_test

import (
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

func snap(batch string, at time.Time, crc uint64, rx, cpu float64) metrics.Snapshot {
	d := swtele.New(device.Device{Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	d.Observe(swtele.DimCounters, evidence.StatusComplete)
	d.Collect(swtele.DimCounters, at)
	d.Observe(swtele.DimOptics, evidence.StatusComplete)
	d.Collect(swtele.DimOptics, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Collect(swtele.DimCPU, at)
	i := d.Interfaces.Ensure("GE1/0/1")
	i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
	i.Counters.CRC = swtele.Some(crc)
	i.Optics = &swtele.Transceiver{Present: true, DOM: swtele.DOMSupported,
		Lanes: []swtele.Lane{{Index: 1, RxPower: swtele.Reading{Value: swtele.Some(rx)}}, {Index: 2, RxPower: swtele.Reading{Value: swtele.Some(rx + 1)}}}}
	d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(cpu)}}
	return metrics.From(batch, at, []*swtele.Device{d})
}

func TestTrend(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snaps := []metrics.Snapshot{
		snap("b1", t0, 100, -3, 10),
		snap("b2", t0.Add(2*time.Hour), 300, -4, 20),
		snap("b3", t0.Add(4*time.Hour), 500, -5, 30),
		snap("b4", t0.Add(6*time.Hour), 20, -6, 25), // counters cleared
	}
	crc := metrics.Trend(snaps, metrics.CRC, nil, nil)
	if len(crc) != 1 || crc[0].Growth() != 400 || crc[0].Growing() != 2 || !crc[0].Points[3].Reset || crc[0].Points[1].PerHour.V != 100 {
		t.Fatalf("crc %+v", crc)
	}
	if crc[0].Sustained() {
		t.Error("a reset counter is not sustained growth")
	}
	if s := metrics.Trend(snaps[:3], metrics.CRC, nil, nil); !s[0].Sustained() {
		t.Error("growth in every interval is sustained")
	}
	rx := metrics.Trend(snaps, metrics.Rx, nil, func(p string) bool { return p == "GE1/0/1" })
	if len(rx) != 1 || rx[0].Points[0].Value.String() != "-3" || !rx[0].Sustained() || rx[0].Change() != -3 {
		t.Errorf("rx (weakest lane, falling) %+v", rx)
	}
	cpu := metrics.Trend(snaps, metrics.CPU, map[string]bool{"192.0.2.1": true}, nil)
	if len(cpu) != 1 || cpu[0].Port != "" || cpu[0].Sustained() || cpu[0].Change() != 15 {
		t.Errorf("cpu %+v", cpu)
	}
	if none := metrics.Trend(snaps, metrics.CPU, map[string]bool{"198.51.100.1": true}, nil); len(none) != 0 {
		t.Errorf("filtered %+v", none)
	}
}

func TestTrendObservationTimesAndExactGrowth(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const start = uint64(1 << 55)
	build := func(batch string, deviceHour, counterHour int, count uint64) metrics.Snapshot {
		observed := at.Add(time.Duration(deviceHour) * time.Hour)
		d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, observed)
		d.Observe(swtele.DimCPU, evidence.StatusComplete)
		d.Collect(swtele.DimCPU, observed)
		d.Observe(swtele.DimCounters, evidence.StatusComplete)
		d.Collect(swtele.DimCounters, at.Add(time.Duration(counterHour)*time.Hour))
		name := "GE1/0/1"
		if batch == "c" {
			name = "GigabitEthernet1/0/1"
		}
		i := d.Interfaces.Ensure(name)
		i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
		i.Counters.CRC, i.Speed = swtele.Some(count), swtele.Some[uint64](1_000)
		d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(0.)}}
		return metrics.From(batch, observed, []*swtele.Device{d})
	}
	snaps := []metrics.Snapshot{build("a", 0, 0, start), build("b", 1, 0, start), build("c", 2, 2, start+1)}
	snaps = []metrics.Snapshot{snaps[2], snaps[0], snaps[1]}
	crc := metrics.Trend(snaps, metrics.CRC, nil, nil)
	if len(crc) != 1 || len(crc[0].Points) != 2 || crc[0].Points[0].Batch != "a" || crc[0].Growth() != 1 || crc[0].Change() != 1 || crc[0].Points[1].PerHour.V != 0.5 {
		t.Errorf("counter samples or exact growth = %+v", crc)
	}
	if cpu := metrics.Trend(snaps, metrics.CPU, nil, nil); len(cpu) != 1 || len(cpu[0].Points) != 3 {
		t.Errorf("independent CPU samples = %+v", cpu)
	}
	if u := metrics.Trend(snaps, metrics.Util, nil, nil); len(u) != 0 {
		t.Errorf("utilization without rates = %+v", u)
	}
}

func TestTrendSeparatesReassignedAddress(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	old := snap("a", at, 12, -5, 20)
	fresh := snap("b", at.Add(time.Hour), 92, -5, 30)
	for host, d := range fresh.Devices {
		d.ID = "replacement"
		fresh.Devices[host] = d
	}
	rows := metrics.Trend([]metrics.Snapshot{old, fresh}, metrics.CRC, nil, nil)
	if len(rows) != 2 || rows[0].DeviceID == rows[1].DeviceID {
		t.Fatalf("identities = %+v", rows)
	}
	for _, row := range rows {
		if len(row.Points) != 1 || row.Points[0].Delta.OK || row.Points[0].Reset {
			t.Fatalf("incorrect baseline: %+v", row)
		}
	}
}

func TestObservationBoundaries(t *testing.T) {
	t.Parallel()
	var snaps []metrics.Snapshot
	var prev *swtele.Device
	for n, label := range []struct{ platform, view string }{{"h3c", "blue"}, {"h3c", "red"}, {"ios", "red"}} {
		at := time.Unix(int64(n+1), 0)
		d := swtele.New(device.Device{ID: "edge", Platform: label.platform, Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"view": label.view}}, at)
		d.Observe(swtele.DimCounters, evidence.StatusComplete)
		d.Collect(swtele.DimCounters, at)
		i := d.Interfaces.Ensure("GE1/0/1")
		i.Kind = swtele.KindPhysical
		i.Counters.CRC = swtele.Some(uint64(n + 1))
		if prev != nil && (d.SampleInterval(prev, swtele.DimCounters) != 0 || !d.SameInventoryDevice(prev.Identity)) {
			t.Fatal("cross-generation interval", label)
		}
		snaps = append(snaps, metrics.From(at.String(), at, []*swtele.Device{d}))
		prev = d
	}
	series := metrics.Trend(snaps, metrics.CRC, nil, nil)
	if len(series) != 3 {
		t.Fatal(series)
	}
	for _, s := range series {
		if s.DeviceID != "edge" || s.DeviceKey == "" || len(s.Points) != 1 || s.Points[0].Delta.OK {
			t.Fatal(s)
		}
	}
	ms := metrics.Metrics()
	ms[0] = ""
	if metrics.Metrics()[0] == "" {
		t.Fatal("shared metric slice")
	}
}

func TestIncompleteCoverageInterruptsTrend(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snaps := []metrics.Snapshot{snap("a", at, 1, -1, 10), snap("b", at.Add(time.Hour), 2, -2, 20), snap("c", at.Add(2*time.Hour), 3, -3, 30), snap("d", at.Add(3*time.Hour), 4, -4, 40)}
	const host = "192.0.2.1"
	d := snaps[1].Devices[host]
	d.Coverage = d.Coverage.With(swtele.DimCounters, evidence.StatusPartial).With(swtele.DimCPU, evidence.StatusFailed)
	snaps[1].Devices[host] = d
	for _, metric := range []metrics.Metric{metrics.CRC, metrics.CPU} {
		got := metrics.Trend(snaps, metric, nil, nil)
		if len(got) != 1 || len(got[0].Points) != 3 || got[0].Sustained() || !got[0].Points[1].AfterGap || got[0].Points[1].Delta.OK {
			t.Fatalf("bridged %s: %+v", metric, got)
		}
		if metric == metrics.CRC && got[0].Growth() != 1 {
			t.Fatal(got)
		}
	}
}

func TestTrendCompleteDimensionMissingMetric(t *testing.T) {
	t.Parallel()
	const host = "192.0.2.1"
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, missing := range []string{"field", "port"} {
		t.Run(missing, func(t *testing.T) {
			t.Parallel()
			var snaps []metrics.Snapshot
			for n, batch := range []string{"a", "b", "c", "d"} {
				s := snap(batch, at.Add(time.Duration(n)*time.Hour), uint64(n+1), -float64(n), float64(n))
				d := s.Devices[host]
				d.Ports["GE1/0/2"] = d.Ports["GE1/0/1"]
				if n == 1 {
					if missing == "port" {
						delete(d.Ports, "GE1/0/1")
					} else {
						d.Ports["GE1/0/1"] = metrics.Port{}
					}
					d.CPU = swtele.Opt[float64]{}
				}
				s.Devices[host] = d
				snaps = append(snaps, s)
			}
			snaps[1], snaps[2] = snaps[2], snaps[1]
			for _, metric := range []metrics.Metric{metrics.CRC, metrics.Rx, metrics.CPU} {
				got := metrics.Trend(snaps, metric, nil, nil)
				if len(got) == 0 || len(got[0].Points) != 3 || !got[0].Points[1].AfterGap || got[0].Points[1].Delta.OK || got[0].Points[1].PerHour.OK || got[0].Points[2].AfterGap || got[0].Sustained() {
					t.Fatalf("%s crossed an incomplete series: %+v", metric, got)
				}
				if metric == metrics.CRC && got[0].Growth() != 1 {
					t.Fatal(got)
				}
				if metric.PortLevel() && (len(got) != 2 || !got[1].Sustained()) {
					t.Fatalf("unrelated port interrupted: %+v", got)
				}
			}
		})
	}
}

func BenchmarkTrendSparseCounters(b *testing.B) {
	const host = "192.0.2.1"
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var snapshots []metrics.Snapshot
	for n := range 48 {
		s := snap(strconv.Itoa(n), at.Add(time.Duration(n)*time.Hour), uint64(n+1), 0, 0)
		d := s.Devices[host]
		for port := 2; port <= 48; port++ {
			if (port+n)%7 != 0 {
				d.Ports["GE1/0/"+strconv.Itoa(port)] = d.Ports["GE1/0/1"]
			}
		}
		snapshots = append(snapshots, s)
	}
	b.ReportAllocs()
	for b.Loop() {
		if len(metrics.Trend(snapshots, metrics.CRC, nil, nil)) != 48 {
			b.Fatal("missing series")
		}
	}
}

func TestWindowSplitsOnlyMeasuredSamples(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const host = "192.0.2.1"
	w := metrics.Window{
		Snapshots: []metrics.Snapshot{
			snap("a", at, 0, -1, 0),
			snap("replay", at, 0, -1, 0),
			snap("b", at.Add(time.Hour), 1, -2, 10),
			snap("d", at.Add(3*time.Hour), 3, -4, 30),
			snap("c", at.Add(2*time.Hour), 2, -3, 20),
			snap("e", at.Add(4*time.Hour), 4, -5, 40),
		},
		Excluded: map[string]map[string]bool{"replay": {host: true}, "c": {host: true}},
	}
	// The excluded host reported CPU and optics, but no CRC for this port.
	d := w.Snapshots[4].Devices[host]
	p := d.Ports["GE1/0/1"]
	p.CRC = swtele.Opt[uint64]{}
	d.Ports["GE1/0/1"] = p
	for _, metric := range []metrics.Metric{metrics.CPU, metrics.Rx} {
		rows := w.Trend(metric, nil, nil)
		if len(rows) != 2 || len(rows[0].Points) != 2 || len(rows[1].Points) != 2 || rows[0].Points[0].Batch != "a" || rows[1].Points[0].Batch != "d" || rows[0].Sustained() {
			t.Fatalf("%s crossed excluded sample or split on replay: %+v", metric, rows)
		}
	}
	rows := w.Trend(metrics.CRC, nil, nil)
	if len(rows) != 1 || len(rows[0].Points) != 4 || rows[0].Growth() != 2 || rows[0].Sustained() ||
		!rows[0].Points[2].AfterGap || rows[0].Points[2].Delta.OK || rows[0].Points[3].Delta.Or(0) != 1 {
		t.Fatalf("missing counter must break the delta without splitting the series: %+v", rows)
	}
}
