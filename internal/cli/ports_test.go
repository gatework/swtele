package cli_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/capacity"
	"github.com/gatework/swtele/internal/cli"
	"github.com/gatework/swtele/metrics"
)

const firstCRC uint64 = 1 << 55

func portDevice(at, sample time.Time, renewed bool) *swtele.Device {
	d := swtele.New(device.Device{Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates, swtele.DimFlap} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, sample)
	}
	d.Collect(swtele.DimCPU, at)
	d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(0.)}}
	add := func(name string) *swtele.Interface {
		i := d.Interfaces.Ensure(name)
		i.Kind, i.Admin, i.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
		i.Speed = swtele.Some[uint64](1000)
		return i
	}
	one, two, three, four := add("GE1/0/1"), add("GE1/0/2"), add("GE1/0/3"), add("GE1/0/4")
	one.Counters.CRC, one.Rates.OutBps = swtele.Some(firstCRC), swtele.Some(900.)
	one.Counters.In.Packets = swtele.Some[uint64](1e9)
	three.Counters.CRC, three.Rates.InBps = swtele.Some[uint64](30), swtele.Some(0.)
	two.Counters.Out.Discards = swtele.Some[uint64](10)
	one.Counters.Out.Discards = swtele.Some[uint64](9)
	one.Optics = &swtele.Transceiver{Present: true, Lanes: []swtele.Lane{{RxPower: swtele.Reading{Value: swtele.Some(-8.), Th: swtele.Thresholds{LowWarn: swtele.Some(-12.)}}}}}
	four.Oper, four.Flap.Never = swtele.StateDown, true
	d.Config = &swtele.DeviceConfig{Ports: map[string]*swtele.PortConfig{four.Name: {Shutdown: swtele.Some(true)}}}
	if renewed {
		two.Counters.Out.Discards = swtele.Some[uint64](17)
		one.Counters.CRC, one.Counters.In.Packets = swtele.Some(firstCRC+17), swtele.Some[uint64](1e9+1e3)
		two.Counters.CRC = swtele.Some[uint64](7)
		three.Counters.CRC = swtele.Some[uint64](0)
	}
	return d
}

func TestPortReportsUseTheSameSamples(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	s, err := store.Open(nboot.Env{App: "swtele", Home: home}.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var carried string
	for n := range 3 {
		observed, sample := at.Add(time.Duration(n)*time.Hour), at
		if n == 2 {
			sample = observed
		}
		batch, err := s.Save(t.Context(), observed, "", []*swtele.Device{portDevice(observed, sample, n == 2)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			carried = batch.Batch
		}
	}
	run := func(args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		code := cli.Run(t.Context(), args, cli.Env{Home: home, Stdout: &out, Stderr: &stderr})
		if code != cli.ExitOK {
			t.Fatalf("%v: %s", args, stderr.String())
		}
		return out.String()
	}
	for _, cmd := range []string{"port", "errors"} {
		rows, err := csv.NewReader(strings.NewReader(run(cmd, "--growing", "--format", "csv"))).ReadAll()
		if err != nil || len(rows) != 2 || rows[1][1] != "GE1/0/1" {
			t.Fatalf("%s --growing: %v, %v", cmd, rows, err)
		}
		if data := run(cmd, "--growing", "--format", "csv", "--batch", carried); strings.Contains(data, "GE1/0/") {
			t.Fatalf("%s reported growth during CPU-only refresh: %s", cmd, data)
		}
	}
	if rows, err := csv.NewReader(strings.NewReader(run("port", "--util-above", "0", "--format", "csv"))).ReadAll(); err != nil ||
		len(rows) != 3 || rows[1][1] != "GE1/0/1" || rows[2][1] != "GE1/0/3" {
		t.Fatalf("measured utilization at or above zero = %v, %v", rows, err)
	}
	readResult := func(target any, args ...string) error {
		t.Helper()
		var doc struct {
			Schema string
			Result json.RawMessage
		}
		if err := json.Unmarshal([]byte(run(args...)), &doc); err != nil {
			return err
		}
		if want := "swtele." + args[0] + ".v1"; doc.Schema != want {
			t.Fatalf("schema = %q, want %q", doc.Schema, want)
		}
		return json.Unmarshal(doc.Result, target)
	}
	counterRows, err := csv.NewReader(strings.NewReader(run("errors", "--kind", "discards", "--growing", "--format", "csv"))).ReadAll()
	if err != nil || len(counterRows) != 2 || counterRows[1][1] != "GE1/0/2" || counterRows[0][5] != "出向丢弃" || counterRows[1][5] != "17" || counterRows[1][6] != "7" {
		t.Fatalf("discard growth: %v, %v", counterRows, err)
	}
	if text := run("optics", "--abnormal", "--abnormal-margin", "5"); !strings.Contains(text, "收光余量不足") || !strings.Contains(text, "异常 1") {
		t.Fatalf("optical margin: %s", text)
	}
	var capRows []capacity.Summary
	if err := readResult(&capRows, "capacity", "--json"); err != nil || len(capRows) != 1 ||
		capRows[0].Disabled != 1 || len(capRows[0].Idle) != 0 || len(capRows[0].Hot) != 1 || capRows[0].Hot[0].Percent != 90 {
		t.Fatalf("capacity = %+v, %v", capRows, err)
	}
	var risk []struct{ Detail string }
	if err := readResult(&risk, "risk", "--rule", "counters.error_growth", "--json"); err != nil ||
		len(risk) != 1 || !strings.Contains(risk[0].Detail, "CRC +17") {
		t.Fatalf("risk = %+v, %v", risk, err)
	}
	trend := func(port, metric string) []metrics.Point {
		t.Helper()
		var series []metrics.Series
		if err := readResult(&series, "trend", "--port", port, "--metric", metric, "--json"); err != nil {
			t.Fatal(err)
		}
		if len(series) == 0 {
			return nil
		}
		return series[0].Points
	}
	if p := trend("GE1/0/1", "crc"); len(p) != 2 || p[1].Value.String() != "36028797018963985" || p[1].Delta.V != 17 || p[1].PerHour.V != 8.5 {
		t.Fatalf("exact counter trend = %+v", p)
	}
	if p := trend("GE1/0/2", "crc"); len(p) != 1 || p[0].Delta.OK {
		t.Fatalf("first observation = %+v", p)
	}
	if p := trend("GE1/0/3", "crc"); len(p) != 2 || !p[1].Reset || p[1].Delta.OK {
		t.Fatalf("counter reset = %+v", p)
	}
	if p := trend("GE1/0/3", "util"); len(p) != 2 || p[1].Value.String() != "0" || len(trend("GE1/0/2", "util")) != 0 {
		t.Fatalf("zero and missing rates = %+v", p)
	}
}
