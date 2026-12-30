package cli

import (
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

func TestSummaryRanksExactGrowthAndKeepsTies(t *testing.T) {
	t.Parallel()
	makeRow := func(name string, last uint64) metrics.Series {
		s := metrics.Series{Device: name, Metric: metrics.CRC}
		var prev swtele.Opt[uint64]
		for n, v := range []uint64{0, math.MaxUint64, 0, last} {
			p := metrics.Point{
				At:            time.Unix(int64(n), 0),
				Value:         json.Number(strconv.FormatUint(v, 10)),
				CounterChange: swtele.CounterDelta(prev, swtele.Some(v), time.Second),
			}
			prev = swtele.Some(v)
			s.Points = append(s.Points, p)
		}
		return s
	}
	rows := []metrics.Series{makeRow("b", 1), makeRow("c", 2), makeRow("a", 1)}
	table := summaryTable(rows, metrics.CRC)
	for i, want := range []string{"c", "b", "a"} {
		if rows[i].Device != want || table.Rows[i][0] != want || table.Rows[i][4] != rows[i].TotalGrowth().String() {
			t.Fatalf("ordering or exact growth lost: %v", table.Rows)
		}
	}
}

func BenchmarkTrendSummary(b *testing.B) {
	for _, m := range []metrics.Metric{metrics.CRC, metrics.Rx} {
		b.Run(string(m), func(b *testing.B) {
			rows := make([]metrics.Series, 1024)
			for i := range rows {
				s := metrics.Series{Device: "leaf", Port: "GE1/0/" + strconv.Itoa(i+1), Metric: m}
				v := uint64(0)
				for n := range 32 {
					step := uint64((i*17 + n*31) % 997)
					v += step
					p := metrics.Point{At: time.Unix(int64(n)*3600, 0), Value: json.Number(strconv.FormatUint(v, 10))}
					if m.Counter() && n > 0 {
						p.Delta = swtele.Some(step)
					}
					if m == metrics.Rx {
						p.Value = json.Number(strconv.FormatFloat(-float64(v)/1000, 'f', 3, 64))
					}
					s.Points = append(s.Points, p)
				}
				rows[i] = s
			}
			b.ReportAllocs()
			for b.Loop() {
				if len(summaryTable(slices.Clone(rows), m).Rows) != len(rows) {
					b.Fatal("missing rows")
				}
			}
		})
	}
}

func TestTrendSummaryOrdersGaugesAndPages(t *testing.T) {
	t.Parallel()
	for _, m := range []metrics.Metric{metrics.CPU, metrics.Rx} {
		rows := []metrics.Series{}
		for _, v := range []struct {
			name string
			last json.Number
		}{{"a", "9"}, {"b", "15"}, {"c", "8"}, {"d", "15"}} {
			rows = append(rows, metrics.Series{Device: v.name, Metric: m, Points: []metrics.Point{{Value: "10"}, {Value: v.last}}})
		}
		table := summaryTable(rows, m)
		want := []string{"b", "d", "a", "c"}
		if m == metrics.Rx {
			want = []string{"c", "a", "b", "d"}
		}
		for i, name := range want {
			if rows[i].Device != name || table.Rows[i][0] != name || table.Rows[i][4] != signed(rows[i].Change()) {
				t.Fatalf("%s: misplaced series or stale change at %d: %v", m, i, table.Rows)
			}
		}
		flags := outFlags{}
		cmd := &cobra.Command{}
		flags.add(cmd, 50)
		if err := cmd.ParseFlags([]string{"--offset", "1", "--limit", "2"}); err != nil {
			t.Fatal(err)
		}
		page, err := selectedRows(&flags, table, rows)
		if err != nil || len(page) != 2 || page[0].Device != want[1] || page[1].Device != want[2] {
			t.Fatalf("%s: unexpected page %v, %v", m, page, err)
		}
	}
}
