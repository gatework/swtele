package cli

import (
	"cmp"
	"fmt"
	"math"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func needsTrendBaseline(series []metrics.Series, metric metrics.Metric, sustained bool) bool {
	if !metric.Counter() && !sustained {
		return false
	}
	minimum := 2
	if sustained {
		minimum = 3
	}
	return len(series) == 0 || slices.ContainsFunc(series, func(s metrics.Series) bool {
		if len(s.Points) < minimum {
			return true
		}
		return slices.ContainsFunc(s.Points[len(s.Points)-minimum+1:], func(p metrics.Point) bool { return p.AfterGap })
	})
}

func trendSelection(cmd *cobra.Command, s *session, args []string, keep map[string]bool, machine bool) (ledger.Selection, error) {
	if !s.selected {
		return ledger.Selection{}, nil
	}
	sel, err := selectDevices(cmd, args)
	if err != nil {
		return ledger.Selection{}, err
	}
	selected, _ := indexedSelection(cmd, sel, machine)
	selected.Hosts = keep
	return selected, nil
}

func (a *app) trendCmd() *cobra.Command {
	var metric, port, resolution string
	var window dateRange
	var batches int
	var sustained bool
	var o outFlags
	cmd := &cobra.Command{
		Use: "trend [选择器...]", Aliases: []string{"趋势"}, Short: shortTrend,
		Example: "  swtele trend --metric crc                  # 近 10 个批次错包增长最多的端口\n" +
			"  swtele trend SW01 --port GE1/0/1 --metric crc   # 逐批次序列\n" +
			"  swtele trend --metric rx --sustained        # 收光持续下降的端口\n" +
			"  swtele trend role=core --metric cpu --batches 30",
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := metrics.ParseMetric(metric)
			if err != nil {
				return invalid("无效的指标，请用 --metric 指定 %s", strings.Join(workflow.MeasurementMetrics(), "、"))
			}
			if port != "" && !m.PortLevel() {
				return invalid("设备指标请去掉 --port")
			}
			if window.active() || cmd.Flags().Changed("resolution") {
				if a.batch != "" || cmd.Flags().Changed("batches") {
					return invalid("历史时间窗口与 --batch、--batches 不能组合")
				}
				return a.archiveTrend(cmd, args, m, port, resolution, window, sustained, &o)
			}
			s, err := a.session(cmd, args, false)
			if err != nil {
				return err
			}
			keep, identities := trendMembers(s)
			selected, err := trendSelection(cmd, s, args, keep, a.json)
			if err != nil {
				return err
			}
			samples, err := s.r.App.Ledgers.SelectedMetricsWindow(cmd.Context(), s.v.Ledger.Batch, batches, selected)
			if err != nil {
				return friendly(err)
			}
			snaps := samples.Snapshots
			if len(snaps) == 0 {
				return friendly(ledger.ErrNoBatch)
			}
			var pick func(string) bool
			if port != "" {
				k := swtele.InterfaceKey(port)
				pick = func(p string) bool { return swtele.InterfaceKey(p) == k }
			}
			all := samples.Trend(m, keep, pick)
			all = slices.DeleteFunc(all, func(x metrics.Series) bool { return identities[x.Mgmt] != x.DeviceKey })
			a.requirePreviousSample(needsTrendBaseline(all, m, sustained))
			total := len(all)
			rows := slices.DeleteFunc(all, func(x metrics.Series) bool {
				// A counter that never grew is no trend; neither is a
				// series that did not worsen every time, with --sustained.
				return m.Counter() && port == "" && x.Growing() == 0 || sustained && !x.Sustained()
			})
			span := fmt.Sprintf("%d 个批次（%s ～ %s）", len(snaps), s.clk.time(snaps[0].At), s.clk.time(snaps[len(snaps)-1].At))
			if len(rows) == 1 && a.outputFormat(o.format) != "json" {
				return a.emit(&o, "指标序列", seriesTable(s, rows[0]), rows, span+"，时间均为 "+s.clk.zone())
			}
			t := summaryTable(rows, m)
			notes := []string{matched(len(rows), total, "条序列") + "；" + span}
			if len(snaps) < 2 {
				notes = append(notes, "只有一个批次，无法计算变化")
			}
			return emitProjected(a, &o, m.Title()+"趋势", t, rows, describeTrend, append(notes, s.dataNote())...)
		},
	}
	choices := workflow.MeasurementMetrics()
	cmd.Flags().StringVar(&metric, "metric", "crc", "指标，可选 "+strings.Join(choices, "、"))
	ncli.SetChoices(cmd.Flag("metric"), choices...)
	cmd.Flags().StringVar(&port, "port", "", flagPort)
	cmd.Flags().IntVar(&batches, "batches", 10, flagBatches)
	cmd.Flags().BoolVar(&sustained, "sustained", false, flagSustained)
	window.flags(cmd)
	cmd.Flags().StringVar(&resolution, "resolution", "raw", "历史时间窗口粒度 raw（逐点）或 day（UTC 日汇总），不可与 --batches 或 --batch 同用")
	ncli.SetFlagContract(cmd.Flag("batches"), ncli.FlagContract{Exclusive: []string{"resolution", "from", "to"}})
	ncli.SetFlagContract(cmd.Flag("resolution"), ncli.FlagContract{Exclusive: []string{"batches", "batch"}})
	o.add(cmd, 50)
	return cmd
}

// Project comparisons only for selected rows. Both archive and batch reads
// use the original metric engine's gap and reset decisions.
type trendSeries struct {
	metrics.Series
	Points []trendPoint `json:"points"`
}

type trendPoint struct {
	metrics.Point
	Comparison string  `json:"comparison"`
	Previous   string  `json:"previous_batch,omitempty"`
	Elapsed    float64 `json:"elapsed_seconds,omitempty"`
}

func describeTrend(series metrics.Series) trendSeries {
	out := trendSeries{Series: series, Points: make([]trendPoint, len(series.Points))}
	for i, point := range series.Points {
		p := &out.Points[i]
		p.Point = point
		if i == 0 {
			p.Comparison = "baseline"
			continue
		}
		prev := series.Points[i-1]
		p.Previous = prev.Batch
		switch {
		case point.AfterGap:
			p.Comparison = "gap"
		case point.Reset:
			p.Comparison = "reset"
		case prev.At.IsZero() || !point.At.After(prev.At) || series.Metric.Counter() && !point.Delta.OK:
			p.Comparison = "incomplete"
		default:
			p.Comparison = "comparable"
			p.Elapsed = point.At.Sub(prev.At).Seconds()
		}
	}
	return out
}

// Keep each series paired with its precomputed sort key. With a wide
// window, re-summing every point per comparison dominates the report.
type trendOrder struct {
	rows    []metrics.Series
	growth  []*big.Int
	changes []float64
	rx      bool
}

func (r trendOrder) Len() int { return len(r.rows) }

func (r trendOrder) Less(i, j int) bool {
	if r.growth != nil {
		return r.growth[i].Cmp(r.growth[j]) > 0
	}
	if math.IsNaN(r.changes[i]) || math.IsNaN(r.changes[j]) {
		return !math.IsNaN(r.changes[i])
	}
	if r.rx {
		return cmp.Less(r.changes[i], r.changes[j])
	}
	return cmp.Less(r.changes[j], r.changes[i])
}

func (r trendOrder) Swap(i, j int) {
	r.rows[i], r.rows[j] = r.rows[j], r.rows[i]
	if r.growth != nil {
		r.growth[i], r.growth[j] = r.growth[j], r.growth[i]
	} else {
		r.changes[i], r.changes[j] = r.changes[j], r.changes[i]
	}
}

// summaryTable ranks series: counters by growth, gauges by change in the
// bad direction.
func summaryTable(rows []metrics.Series, m metrics.Metric) *report.Table {
	counter := m.Counter()
	order := trendOrder{rows: rows, rx: m == metrics.Rx}
	if counter {
		order.growth = make([]*big.Int, len(rows))
		for i, s := range rows {
			order.growth[i] = s.TotalGrowth()
		}
	} else {
		order.changes = make([]float64, len(rows))
		for i, s := range rows {
			if len(s.Points) < 2 || slices.ContainsFunc(s.Points, func(p metrics.Point) bool { return p.AfterGap }) {
				order.changes[i] = math.NaN()
				continue
			}
			order.changes[i] = s.Change()
		}
	}
	sort.Stable(order)
	cols := []string{"设备", "端口", "起始", "最新", "变化", "持续"}
	if counter {
		cols = []string{"设备", "端口", "起始", "最新", "累计增长", "每小时", "增长批次", "持续"}
	}
	t := &report.Table{Columns: cols, Rows: make([][]string, 0, len(rows))}
	for i, x := range rows {
		first, last := x.Points[0], x.Points[len(x.Points)-1]
		mark := "-"
		if x.Sustained() {
			mark = "是"
		}
		if counter {
			growth := order.growth[i]
			total, _ := growth.Float64()
			var elapsed float64
			var known int
			for n, p := range x.Points {
				if n > 0 && p.Delta.OK {
					known++
					elapsed += p.At.Sub(x.Points[n-1].At).Hours()
				}
			}
			hourly, delta := "-", "-"
			if known > 0 {
				hourly, delta = strconv.FormatFloat(total/elapsed, 'f', 1, 64), growth.String()
			}
			t.Add(x.Device, dash(x.Port), first.Value.String(), last.Value.String(), delta, hourly,
				fmt.Sprintf("%d/%d", x.Growing(), known), mark)
			continue
		}
		change := "-"
		if !math.IsNaN(order.changes[i]) {
			change = signed(order.changes[i])
		}
		t.Add(x.Device, dash(x.Port), pointText(first, m), pointText(last, m), change, mark)
	}
	return t
}

func gaugeTable(s *session, x metrics.Series) *report.Table {
	t := &report.Table{Columns: []string{"批次", "时间", x.Metric.Title(), "变化"}}
	if x.Metric.Windowed() {
		t.Columns = append(t.Columns, "窗口（秒）")
	}
	for n, p := range x.Points {
		change := "-"
		if p.AfterGap {
			change = "观测间断或窗口不可比"
		} else if n > 0 {
			v, _ := p.Value.Float64()
			prev, _ := x.Points[n-1].Value.Float64()
			change = signed(v - prev)
		}
		row := []string{p.Batch, s.clk.time(p.At), pointText(p, x.Metric), change}
		if x.Metric.Windowed() {
			window := "未知"
			if p.WindowSeconds > 0 {
				window = num(p.WindowSeconds)
			}
			row = append(row, window)
		}
		t.Add(row...)
	}
	return t
}

func seriesTable(s *session, x metrics.Series) *report.Table {
	if !x.Metric.Counter() {
		return gaugeTable(s, x)
	}
	t := &report.Table{Columns: []string{"批次", "时间", x.Metric.Title(), "增长", "每小时"}}
	for _, p := range x.Points {
		delta, rate := "-", "-"
		switch {
		case p.AfterGap:
			delta = "观测间断"
		case p.Reset:
			delta = "计数清零或重启"
		case p.Delta.OK:
			delta, rate = count(p.Delta), strconv.FormatFloat(p.PerHour.V, 'f', 1, 64)
		}
		t.Add(p.Batch, s.clk.time(p.At), pointText(p, x.Metric), delta, rate)
	}
	return t
}

func pointText(p metrics.Point, m metrics.Metric) string {
	if m.Counter() {
		return p.Value.String()
	}
	gauge, _ := p.Value.Float64()
	return num(gauge)
}

func num(v float64) string {
	if v == float64(int64(v)) {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}

func signed(v float64) string {
	if v > 0 {
		return "+" + num(v)
	}
	return strings.TrimSpace(num(v))
}

func trendMembers(s *session) (map[string]bool, map[string]string) {
	hosts := make(map[string]bool, len(s.devs))
	ids := make(map[string]string, len(s.devs))
	for _, d := range s.devs {
		host := d.Identity.Mgmt.String()
		hosts[host] = true
		ids[host] = swtele.ObservationKey(d.Identity)
	}
	return hosts, ids
}
