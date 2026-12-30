package cli

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/report"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

func (w *dateRange) active() bool { return w.from != "" || w.to != "" }

func (a *app) archivedBatches(cmd *cobra.Command, r *bootstrap.Resources, window dateRange, o *outFlags) error {
	clk := clock{loc: r.Location}
	from, to, err := window.times(r.Location)
	if err != nil {
		return err
	}
	list, err := r.Archive().Batches(cmd.Context(), from, to)
	if err != nil {
		return err
	}
	if a.batch != "" {
		list = slices.DeleteFunc(list, func(b history.Batch) bool { return b.Batch != a.batch })
	}
	slices.Reverse(list)
	t := &report.Table{Columns: []string{"批次", "发布时间", "可查基础表项"}}
	for _, b := range list {
		t.Add(b.Batch, clk.time(b.At), detailState(b.Detail))
	}
	return emitRows(a, o, "归档批次", t, list, "时间均为 "+clk.zone())
}

func detailState(detail bool) string {
	if detail {
		return "可查询"
	}
	return "已裁剪"
}

func (a *app) attachmentWindow(cmd *cobra.Command, r *bootstrap.Resources, window dateRange, ip, mac string, o *outFlags) error {
	clk := clock{loc: r.Location}
	if a.batch != "" {
		return invalid("--batch 与 --from/--to 不能组合")
	}
	from, to, err := window.times(r.Location)
	if err != nil {
		return err
	}
	if addr, err := netip.ParseAddr(ip); err == nil {
		ip = addr.Unmap().String()
	}
	seen, err := r.Archive().Attachments(cmd.Context(), ip, mac, from, to)
	if err != nil {
		return err
	}
	t := &report.Table{Columns: []string{"采样时间", "IP", "MAC", "接入设备与端口", "对端", "VLAN", "定位结论"}}
	for _, s := range seen {
		t.Add(clk.time(s.ObservedAt), s.IP.String(), s.MAC.String(), attachmentPorts(s.Device, s.Port, s.Ports), attachmentPeers(s.Peers, s.Associations, s.Level), vlanNum(s.VLAN), locationLevel(s.Level, s.Confidence))
	}
	return emitRows(a, o, "终端接入观测", t, seen, "采样时间按 "+clk.zone()+" 显示")
}

func locationLevel(level string, confidence locate.Confidence) string {
	l := located{Level: cmp.Or(level, string(confidence))}
	return dash(l.conclusion())
}

func attachmentPorts(name, port string, ports []locate.Port) string {
	if len(ports) == 0 {
		return dash(strings.TrimSpace(name + " " + port))
	}
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, p.Device+" "+p.Interface)
	}
	return strings.Join(out, "、")
}

func attachmentPeers(peers []locate.Peer, associations []locate.Association, level string) string {
	var names []string
	for _, p := range peers {
		names = append(names, accessPeerText(p))
	}
	for _, a := range associations {
		var label string
		switch {
		case a.AP != "" && (level == "wireless_ap" || level == "ambiguous"):
			label = "控制器记录 AP " + a.AP
			if a.SSID != "" {
				label += "，SSID " + a.SSID
			}
		case a.Remote.IsValid():
			label = "VTEP " + a.Remote.String()
		case a.Port != "":
			label = a.Device.String() + " " + a.Port
		}
		if label != "" && !slices.Contains(names, label) {
			names = append(names, label)
		}
	}
	return dash(strings.Join(names, "、"))
}

// archiveTrend uses the identities recorded at sampling so retired devices
// remain queryable during retention.
func (a *app) archiveTrend(cmd *cobra.Command, args []string, m metrics.Metric, port, resolution string, w dateRange, sustained bool, o *outFlags) error {
	if resolution != "raw" && resolution != "day" {
		return invalid("无效的 --resolution，可选 raw 或 day")
	}
	if sustained && resolution == "day" {
		return invalid("--sustained 需要逐点观测")
	}
	sel, err := selectDevices(cmd, args)
	if err != nil {
		return err
	}
	r, err := a.resources(cmd.Context(), true, true)
	if err != nil {
		return err
	}
	zone := r.Location
	if resolution == "day" {
		zone = time.UTC
	}
	from, to, err := w.times(zone)
	if err != nil {
		return err
	}
	filter, err := archiveMetricFilter(cmd, sel, args, port)
	if err != nil {
		return err
	}

	if resolution == "day" {
		if (!from.IsZero() && !from.Equal(from.UTC().Truncate(24*time.Hour))) || (!to.IsZero() && !to.Equal(to.UTC().Truncate(24*time.Hour))) {
			return invalid("日汇总的起止时间必须是 UTC 零点")
		}
		data, err := r.Archive().Daily(cmd.Context(), m, from, to, filter)
		if err != nil {
			return err
		}
		t := &report.Table{Columns: []string{"UTC 日期", "设备", "端口", "样本", "最小", "最大", "最新", "均值", "有效增长", "每小时", "清零"}}
		for _, d := range data {
			mean := "-"
			if d.Mean != nil {
				mean = num(*d.Mean)
			}
			t.Add(d.Day.Format(time.DateOnly), d.Device, dash(d.Port), strconv.Itoa(d.Count), d.Min.String(), d.Max.String(), d.Last.String(), mean, dash(d.Growth), dailyRate(d.PerHour), dailyResets(d))
		}
		return emitRows(a, o, m.Title()+"日汇总", t, data)
	}
	data, err := r.Archive().Samples(cmd.Context(), m, from, to, filter)
	if err != nil {
		return err
	}
	if needsTrendBaseline(data, m, sustained) {
		a.freshness = &queryFreshness{Mode: "ledger", Devices: []cache.Freshness{}}
		if r.Environment != nil {
			a.freshness.Environment = r.Environment.Name
		}
		a.requirePreviousSample(true)
	}
	data = slices.DeleteFunc(data, func(x metrics.Series) bool { return sustained && !x.Sustained() })
	if len(data) == 1 && a.outputFormat(o.format) != "json" {
		return a.emit(o, "指标序列", seriesTable(&session{clk: clock{loc: r.Location}}, data[0]), data)
	}
	return emitProjected(a, o, m.Title()+"历史趋势", summaryTable(data, m), data, describeTrend)
}

func archiveMetricFilter(cmd *cobra.Command, sel selection, args []string, port string) (history.MetricFilter, error) {
	filter := history.MetricFilter{Positional: sel.positional, Flags: sel.flags, Port: port}
	// A single IP selector also permits an indexed host lookup. Other
	// selector expressions are evaluated against each recorded identity.
	selectors, err := cmd.Flags().GetStringArray("select")
	if err != nil {
		return history.MetricFilter{}, err
	}
	if len(selectors) == 0 {
		selectors = args
	}
	if len(selectors) == 1 {
		host, err := netip.ParseAddr(strings.TrimPrefix(strings.TrimSpace(selectors[0]), "ip="))
		if err == nil {
			filter.Host = host
		}
	}
	return filter, nil
}

func dailyResets(d history.DailyMetric) string {
	if d.Interrupted || !d.Metric.Counter() {
		return "-"
	}
	return strconv.Itoa(d.Resets)
}

func dailyRate(rate *float64) string {
	if rate == nil {
		return "-"
	}
	return strconv.FormatFloat(*rate, 'f', 2, 64)
}
