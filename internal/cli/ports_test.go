package cli_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/capacity"
	"github.com/gatework/swtele/internal/cli"
	"github.com/gatework/swtele/metrics"
	"github.com/gatework/swtele/query"
)

const firstCRC uint64 = 1 << 55

func portDevice(at, sample time.Time, renewed bool) *swtele.Device {
	d := swtele.New(device.Device{Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates, swtele.DimFlap, swtele.DimOptics, swtele.DimOpticsInv} {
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
	var first, carried string
	for n := range 3 {
		observed, sample := at.Add(time.Duration(n)*time.Hour), at
		if n == 2 {
			sample = observed
		}
		d := portDevice(observed, sample, n == 2)
		d.Config.Ports["GE1/0/1"] = &swtele.PortConfig{Shutdown: swtele.Some(true)}
		d.Config.At = sample.Add(-time.Hour)
		d.Config.Source, d.Config.TimeBasis = "snapshot", "observed"
		d.Observe(swtele.DimConfig, evidence.StatusComplete)
		d.Collect(swtele.DimConfig, d.Config.At)
		batch, err := s.Save(t.Context(), observed, "", []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			carried = batch.Batch
		}
		if n == 0 {
			first = batch.Batch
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
		if data := run(cmd, "--batch", first, "--growing", "--json"); !strings.Contains(data, "previous_sample_required") {
			t.Fatalf("%s did not report the missing first comparison", cmd)
		}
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
			Schema, Operation string
			ResultVersion     int `json:"result_version"`
			Result            json.RawMessage
		}
		if err := json.Unmarshal([]byte(run(args...)), &doc); err != nil {
			return err
		}
		version := 1
		switch args[0] {
		case "port", "errors", "optics":
			version = 2
		}
		if want := "swtele." + args[0]; doc.Schema != "gatework.operation.v2" || doc.Operation != want || doc.ResultVersion != version {
			t.Fatalf("contract %s %s v%d, want %s v%d", doc.Schema, doc.Operation, doc.ResultVersion, want, version)
		}
		return json.Unmarshal(doc.Result, target)
	}
	var ports []struct {
		Device, Port string
		CRC          uint64
	}
	if err := readResult(&ports, "port", "--sort", "CRC", "--desc-order", "--limit", "1", "--format", "json"); err != nil || len(ports) != 1 || ports[0].Port != "GE1/0/1" || ports[0].CRC != 36028797018963985 {
		t.Fatalf("sorted JSON port = %+v, %v", ports, err)
	}
	single, err := csv.NewReader(strings.NewReader(run("port", "--port", "GE1/0/1", "--format", "csv"))).ReadAll()
	if err != nil || len(single) != 2 || single[1][1] != "GE1/0/1" {
		t.Fatalf("single port CSV = %v, %v", single, err)
	}
	counterRows, err := csv.NewReader(strings.NewReader(run("errors", "--kind", "discards", "--growing", "--format", "csv"))).ReadAll()
	if err != nil || len(counterRows) != 2 || counterRows[1][1] != "GE1/0/2" || counterRows[0][5] != "出向丢弃" || counterRows[1][5] != "17" || counterRows[1][6] != "7" {
		t.Fatalf("discard growth: %v, %v", counterRows, err)
	}
	var growing []struct {
		Port   string
		Growth swtele.Opt[uint64] `json:"error_growth"`
	}
	if err := readResult(&growing, "errors", "--growing", "--json"); err != nil || len(growing) != 1 ||
		growing[0].Port != "GE1/0/1" || growing[0].Growth != swtele.Some[uint64](17) {
		t.Fatalf("default inbound error growth: %+v, %v", growing, err)
	}
	var directional []struct {
		Port     string
		Counters []query.CounterReading
	}
	if err := readResult(&directional, "errors", "--kind", "discards", "--growing", "--json"); err != nil || len(directional) != 1 || directional[0].Port != "GE1/0/2" || len(directional[0].Counters) != 2 {
		t.Fatalf("directional growth: %+v, %v", directional, err)
	}
	in, out := directional[0].Counters[0], directional[0].Counters[1]
	if in.Name != "in_discards" || in.Total.OK || in.Delta.OK || out.Name != "out_discards" || out.Total != swtele.Some[uint64](17) || out.Delta != swtele.Some[uint64](7) {
		t.Fatalf("discard observations: in=%+v out=%+v", in, out)
	}
	if text := run("optics", "--abnormal", "--abnormal-margin", "5"); !strings.Contains(text, "收光余量不足") || !strings.Contains(text, "异常 1") {
		t.Fatalf("optical margin: %s", text)
	}
	var modules []struct {
		Assessment string
		Issues     []struct{ What string }
	}
	if err := readResult(&modules, "optics", "--abnormal", "--abnormal-margin", "5", "--json"); err != nil || len(modules) != 1 || modules[0].Assessment != "收光余量不足" || len(modules[0].Issues) != 1 || modules[0].Issues[0].What != "margin" {
		t.Fatalf("optical issues: %+v, %v", modules, err)
	}
	if err := readResult(&modules, "optics", "--margin-below", "0", "--json"); err != nil || len(modules) != 0 {
		t.Fatalf("zero optical margin: %+v, %v", modules, err)
	}
	var capRows []capacity.Summary
	if err := readResult(&capRows, "capacity", "--json"); err != nil || len(capRows) != 1 ||
		capRows[0].Disabled != 0 || capRows[0].Down != 1 || capRows[0].Spare != 0 || len(capRows[0].Idle) != 0 || len(capRows[0].Hot) != 1 || capRows[0].Hot[0].Percent != 90 {
		t.Fatalf("capacity = %+v, %v", capRows, err)
	}
	var risk []struct{ Detail string }
	if err := readResult(&risk, "risk", "--rule", "capacity.utilization", "--json"); err != nil || len(risk) != 1 || !strings.Contains(risk[0].Detail, "90.0%") {
		t.Fatalf("active load hidden by configured shutdown: %+v, %v", risk, err)
	}
	if err := readResult(&risk, "risk", "--rule", "config.admin_state", "--json"); err != nil || len(risk) != 0 {
		t.Fatalf("stale configuration caused an admin alert: %+v, %v", risk, err)
	}
	if body := run("port", "--drift", "--format", "csv"); strings.Contains(body, "GE1/0/") {
		t.Fatalf("stale configuration caused port drift: %s", body)
	}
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
	if p := trend("GE1/0/1", "util"); len(p) != 2 || p[1].Value.String() != "90" {
		t.Fatalf("inherited shutdown hid usage in trend: %+v", p)
	}
	if p := trend("GE1/0/3", "util"); len(p) != 2 || p[1].Value.String() != "0" || len(trend("GE1/0/2", "util")) != 0 {
		t.Fatalf("zero and missing rates = %+v", p)
	}
}

func TestPortAndOpticFiltersRejectInvalidBounds(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"optics", "--abnormal-margin", "NaN"}, {"optics", "--margin-below", "-Inf"},
		{"optics", "--abnormal-spread", "-1"}, {"errors", "--kind", "bad"},
		{"port", "--macs-above", "-1"}, {"port", "--vlan", "4095"},
		{"port", "--rate-above", "+Inf"}, {"port", "--util-above", "101"},
	} {
		var stdout, stderr bytes.Buffer
		code := cli.Run(t.Context(), args, cli.Env{Home: t.TempDir(), Stdout: &stdout, Stderr: &stderr})
		if code != cli.ExitUsage || stdout.Len() != 0 || !strings.Contains(stderr.String(), args[1]) {
			t.Errorf("%v: exit %d, stdout=%q stderr=%q", args, code, &stdout, &stderr)
		}
	}
}

func TestPortDetailsScopeEndpointAddresses(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	s, err := store.Open(nboot.Env{App: "swtele", Home: home}.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := portDevice(at, at, false)
	d.Identity.Site = "east"
	d.Backup = &swtele.ConfigurationBackup{At: at}
	d.Observe(swtele.DimConfigBackup, evidence.StatusComplete)
	d.Interfaces.Get("GE1/0/2").Oper = swtele.StateMonitoring
	d.Interfaces.Get("GE1/0/3").Oper = swtele.StateStandby
	for _, dim := range []evidence.Dimension{swtele.DimMAC, swtele.DimARP, swtele.DimNeighbors} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	mac := swtele.MAC{2, 0, 0, 0, 0, 9}
	d.L3.ARP = []swtele.ARPEntry{
		{IP: netip.MustParseAddr("192.0.2.11"), MAC: mac, VLAN: 10},
		{IP: netip.MustParseAddr("192.0.2.12"), MAC: mac, VLAN: 20},
	}
	d.L2.MACs = []swtele.MACEntry{
		{MAC: mac, Port: "GE1/0/1", VLAN: 10, Kind: swtele.MACDynamic},
		{MAC: mac, Port: "GE1/0/2", VLAN: 20, Kind: swtele.MACDynamic},
	}
	if _, err := s.Save(t.Context(), at, "test", []*swtele.Device{d}, nil); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		code := cli.Run(t.Context(), args, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		if code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, &diag)
		}
		return out.String()
	}
	const selectedPort = "GigabitEthernet1/0/1"
	for _, body := range []string{
		run("port", "sw1", "--port", selectedPort),
		run("endpoints", "sw1", "--port", selectedPort, "--json"),
	} {
		if !strings.Contains(body, "192.0.2.11") || strings.Contains(body, "192.0.2.12") {
			t.Fatalf("wrong endpoint addresses: %s", body)
		}
	}
	summary := run("device", "sw1")
	for _, want := range []string{"配置备份于 2026", "物理口 4（up 1，down 1，管理关闭 0，其他 2）"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("missing %s: %s", want, summary)
		}
	}
}
