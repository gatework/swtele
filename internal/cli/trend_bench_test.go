package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/cli"
	"github.com/gatework/swtele/metrics"
)

// BenchmarkSingleDeviceTrend runs the complete CLI against three current-format batches.
// The legacy case uses the released indented metrics file with no companion index.
func BenchmarkSingleDeviceTrend(b *testing.B) {
	const hosts, ports, batches = 128, 24, 3
	home := b.TempDir()
	root := (nboot.Env{Home: home, App: "swtele"}).ToolDir("")
	st, err := store.Open(root)
	if err != nil {
		b.Fatal(err)
	}
	var ids []string
	for round := range batches {
		at := time.Date(2026, 1, 1, round, 0, 0, 0, time.UTC)
		var devs []*swtele.Device
		for n := range hosts {
			d := swtele.New(device.Device{Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(n + 1)}), Name: fmt.Sprintf("leaf-%03d", n+1)}, at)
			d.Observe(swtele.DimCPU, evidence.StatusComplete)
			d.Collect(swtele.DimCPU, at)
			d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(float64(n%30 + round))}}
			d.Observe(swtele.DimCounters, evidence.StatusComplete)
			d.Collect(swtele.DimCounters, at)
			for p := range ports {
				i := d.Interfaces.Ensure(fmt.Sprintf("GE1/0/%d", p+1))
				i.Kind = swtele.KindPhysical
				i.Counters.CRC = swtele.Some(uint64(n + p + round))
			}
			devs = append(devs, d)
		}
		m, err := st.Save(b.Context(), at, "fixture", devs, nil)
		if err != nil {
			b.Fatal(err)
		}
		ids = append(ids, m.Batch)
	}
	args := []string{"--no-settings", "--offline", "trend", "--select", "ip=192.0.2.64", "--batch", ids[len(ids)-1], "--metric", "cpu", "--batches", "3", "--json"}
	query := func(tb testing.TB, w io.Writer) {
		tb.Helper()
		var diag bytes.Buffer
		code := cli.Run(tb.Context(), args, cli.Env{Home: home, Stdout: w, Stderr: &diag})
		if code != 0 {
			tb.Fatalf("trend exit %d: %s", code, &diag)
		}
	}
	var indexed bytes.Buffer
	query(b, &indexed)
	var doc struct{ Result []metrics.Series }
	if err := json.Unmarshal(indexed.Bytes(), &doc); err != nil || len(doc.Result) != 1 || len(doc.Result[0].Points) != 3 {
		b.Fatalf("unexpected CPU trend: %v %s", err, &indexed)
	}
	series := doc.Result[0]
	if series.Mgmt != "192.0.2.64" || series.Metric != metrics.CPU {
		b.Fatalf("wrong device or metric: %+v", series)
	}
	for i, point := range series.Points {
		if point.Batch != ids[i] || point.Value.String() != fmt.Sprint(3+i) {
			b.Fatalf("unexpected sample in batch %s: %+v", ids[i], point)
		}
	}
	measure := func(b *testing.B) {
		b.Helper()
		var fileCount, byteCount float64
		if trace := os.Getenv("SWTELE_QA_TRACE"); trace != "" {
			traceFile := filepath.Join(b.TempDir(), "reads.jsonl")
			b.Setenv("SWTELE_QA_READS", traceFile)
			b.Setenv("SWTELE_QA_DATA", root)
			query(b, io.Discard)
			f, err := os.Open(traceFile)
			if err != nil {
				b.Fatal(err)
			}
			defer f.Close()
			dec := json.NewDecoder(f)
			files := map[string]bool{}
			n := 0
			for {
				var r struct {
					Path string
					Size int
				}
				if err := dec.Decode(&r); err == io.EOF {
					break
				} else if err != nil {
					b.Fatal(err)
				}
				files[r.Path] = true
				n += r.Size
			}
			if len(files) == 0 || n == 0 {
				b.Fatal("no payload reads recorded")
			}
			fileCount = float64(len(files))
			byteCount = float64(n)
			b.Setenv("SWTELE_QA_READS", "")
		}
		b.ReportAllocs()
		for b.Loop() {
			query(b, io.Discard)
		}
		if fileCount > 0 {
			b.ReportMetric(fileCount, "data-files/op")
			b.ReportMetric(byteCount, "read-B/op")
		}
	}
	comparison := func(doc []byte) string {
		var envelope struct {
			Schema            string
			Result, Freshness json.RawMessage
		}
		if err := json.Unmarshal(doc, &envelope); err != nil {
			b.Fatal(err)
		}
		return envelope.Schema + string(envelope.Result) + string(envelope.Freshness)
	}
	b.Run("indexed", measure)
	for _, id := range ids {
		dir := filepath.Join(root, "ledger", id)
		if err := os.Remove(filepath.Join(dir, "metrics-index.json")); err != nil {
			b.Fatal(err)
		}
	}
	var compact bytes.Buffer
	query(b, &compact)
	if comparison(indexed.Bytes()) != comparison(compact.Bytes()) {
		b.Fatal("indexed and compact query results differ")
	}
	b.Run("unindexed-compact", measure)
	for _, id := range ids {
		path := filepath.Join(root, "ledger", id, "metrics.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			b.Fatal(err)
		}
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, raw, "", "  "); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(path, pretty.Bytes(), 0600); err != nil {
			b.Fatal(err)
		}
	}
	var legacy bytes.Buffer
	query(b, &legacy)
	if comparison(indexed.Bytes()) != comparison(legacy.Bytes()) {
		b.Fatal("indexed and legacy query results differ")
	}
	b.Run("legacy-indented", measure)
}
