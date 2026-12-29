package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

var metricText = map[metrics.Metric]string{
	metrics.CRC: "CRC", metrics.Errors: "输入错误", metrics.Discards: "出向丢弃", metrics.Util: "利用率%",
	metrics.Rx: "收光 dBm", metrics.CPU: "CPU%", metrics.Memory: "内存%", metrics.Temp: "温度℃",
}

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
				return invalid("无效的指标 %q（可选 crc、errors、discards、util、rx、cpu、mem、temp）", metric)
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
			var selected ledger.Selection
			if s.selected {
				sel, err := selectDevices(cmd, args)
				if err != nil {
					return err
				}
				selected, _ = indexedSelection(cmd, sel, a.json)
				selected.Hosts = keep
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
			rows := slices.DeleteFunc(slices.Clone(all), func(x metrics.Series) bool {
				// A counter that never grew is no trend; neither is a
				// series that did not worsen every time, with --sustained.
				return m.Counter() && port == "" && x.Growing() == 0 || sustained && !x.Sustained()
			})
			span := fmt.Sprintf("%d 个批次（%s ～ %s）", len(snaps), s.clk.time(snaps[0].At), s.clk.time(snaps[len(snaps)-1].At))
			if len(rows) == 1 && a.outputFormat(o.format) != "json" {
				return a.emit(&o, "指标序列", seriesTable(s, rows[0]), rows, span+"，时间均为 "+s.clk.zone())
			}
			t := summaryTable(rows, m)
			notes := []string{matched(len(rows), len(all), "条序列") + "；" + span}
			if len(snaps) < 2 {
				notes = append(notes, "只有一个批次，无法计算变化")
			}
			return emitRows(a, &o, metricText[m]+"趋势", t, rows, append(notes, s.dataNote())...)
		},
	}
	cmd.Flags().StringVar(&metric, "metric", "crc", flagMetric)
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

// summaryTable ranks series: counters by growth, gauges by change in the
// bad direction.
func summaryTable(rows []metrics.Series, m metrics.Metric) *report.Table {
	slices.SortStableFunc(rows, func(x, y metrics.Series) int {
		switch {
		case m.Counter():
			return y.TotalGrowth().Cmp(x.TotalGrowth())
		case m == metrics.Rx:
			return cmp.Compare(x.Change(), y.Change())
		default:
			return cmp.Compare(y.Change(), x.Change())
		}
	})
	cols := []string{"设备", "端口", "起始", "最新", "变化", "持续"}
	if m.Counter() {
		cols = []string{"设备", "端口", "起始", "最新", "累计增长", "每小时", "增长批次", "持续"}
	}
	t := &report.Table{Columns: cols}
	for _, x := range rows {
		first, last := x.Points[0], x.Points[len(x.Points)-1]
		mark := "-"
		if x.Sustained() {
			mark = "是"
		}
		if m.Counter() {
			growth := x.TotalGrowth()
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
		t.Add(x.Device, dash(x.Port), pointText(first, m), pointText(last, m), signed(x.Change()), mark)
	}
	return t
}

func seriesTable(s *session, x metrics.Series) *report.Table {
	t := &report.Table{Columns: []string{"批次", "时间", metricText[x.Metric], "增长", "每小时"}}
	for _, p := range x.Points {
		delta, rate := "-", "-"
		switch {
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
