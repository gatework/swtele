package cli

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/metrics"
)

type summaryOptions struct {
	fleetPage
	metric, port, role, compare string
}

func (a *app) telemetrySummaryCmd() *cobra.Command {
	var o summaryOptions
	cmd := &cobra.Command{
		Use: "summary", Short: "查看单项指标的分布、覆盖缺口与排名，可比较两个批次", Args: cobra.NoArgs,
		Long:    "按已发布批次的站点和角色筛选。默认按实测值排序，指定 --compare 后按计数增长或观测差值排序，收光从低到高。历史样本单独标注时效。计数总值不代表近期增长。",
		Example: "  swtele telemetry summary --metric cpu --role core\n  swtele telemetry summary --metric crc --batch 2026-12-28_21-20-00 --compare 2026-12-28_20-20-00",
		RunE:    func(cmd *cobra.Command, _ []string) error { return o.run(cmd, a) },
	}
	o.flags(cmd)
	f := cmd.Flags()
	f.StringVar(&o.metric, "metric", "", "指标，可选 "+strings.Join(workflow.MeasurementMetrics(), "、"))
	ncli.SetChoices(f.Lookup("metric"), workflow.MeasurementMetrics()...)
	f.StringVar(&o.role, "role", "", "规范角色")
	f.StringVar(&o.port, "port", "", "精确端口名，省略时汇总物理口和聚合口")
	f.StringVar(&o.compare, "compare", "", "指定较早的台账批次，仅汇总可比较的观测")
	return cmd
}

func (o *summaryOptions) run(cmd *cobra.Command, a *app) error {
	if err := o.validate(); err != nil {
		return err
	}
	m, err := metrics.ParseMetric(o.metric)
	switch {
	case err != nil:
		return invalid("请用 --metric 指定指标，见 telemetry catalog")
	case cmd.Flags().Changed("port") && (!m.PortLevel() || !swtele.ValidPortName(o.port)):
		return invalid("--port 仅用于端口指标，请指定受支持的准确端口名")
	case cmd.Flags().Changed("role") && (o.role == "" || workflow.PublicRole(o.role) != o.role):
		return invalid("请指定规范设备角色")
	case cmd.Flags().Changed("batch") && !bootstrap.ValidEvidenceID(a.batch):
		return invalid("--batch 需要有效的台账批次")
	case cmd.Flags().Changed("compare") && (!bootstrap.ValidEvidenceID(o.compare) || o.compare == a.batch):
		return invalid("--compare 需要不同的早期台账批次")
	}
	ctx := cmd.Context()
	r, err := a.openResources(ctx, bootstrap.Settings{Query: true, ReadOnly: true, Pinned: true, Offline: true, ExistingInventory: true, NativeOnly: true})
	if err != nil {
		return err
	}
	v, err := r.OpenTelemetry(ctx, a.batch)
	if err != nil {
		return friendly(err)
	}
	var before *workflow.View
	if o.compare != "" {
		before, err = r.OpenTelemetry(ctx, o.compare)
		if err != nil {
			return friendly(err)
		}
		if !v.Ledger.At.After(before.Ledger.At) {
			return invalid("--compare 需要早于目标批次的台账")
		}
	}
	f := workflow.TelemetryFilter{SiteKey: o.site, Role: o.role}
	doc, err := v.SummarizeTelemetry(ctx, f, m, o.port, before, a.evidenceWindow(r))
	if err != nil {
		return err
	}
	doc.Cursor, err = telemetryCursor(o.cursor, o.offset, o.limit, doc)
	if err != nil {
		return err
	}
	start, end, page := o.page(doc.Total, false)
	doc.SelectPage(start, end)
	for _, i := range doc.Items {
		a.bindFleetActions(r, i.NextActions)
	}
	if a.outputFormat(o.format) == "json" {
		return a.invocation.WriteResult(&doc, map[string]any{"batch": doc.Batch, "page": page})
	}
	a.printTelemetrySummary(doc, page)
	return nil
}

func (a *app) printTelemetrySummary(doc workflow.TelemetrySummary, page pageMetadata) {
	w := a.out()
	fmt.Fprintf(w, "台账 %s　%s　目标 %d 台　有效实测 %d/%d　新鲜 %d　参与排名 %d\n", doc.Batch, doc.Metric.Title(), doc.Targets, doc.Observed, doc.Candidates, doc.Fresh, doc.Total)
	label := "实测值"
	if doc.Compare != "" {
		label = "两批变化"
		fmt.Fprintf(w, "对照批次 %s，仅比较两个观测端点。\n", doc.Compare)
	} else if doc.Metric.Counter() {
		fmt.Fprintln(w, "当前累计计数不能说明近期增长。指定 --compare 查看变化。")
	}
	if d := doc.Distribution; d != nil {
		display := func(key string, n float64) string {
			if d.Exact[key] != "" {
				return d.Exact[key]
			}
			return strconv.FormatFloat(n, 'f', -1, 64)
		}
		fmt.Fprintf(w, "%s（%s）　最小 %s　P50 %s　P95 %s　最大 %s\n", label, doc.Unit, display("min", d.Min), display("p50", d.P50), display("p95", d.P95), display("max", d.Max))
	}
	a.printSummaryGaps("设备缺口", doc.DeviceGaps)
	a.printSummaryGaps("指标缺口", doc.Gaps)
	a.printSummaryGaps("时效缺口", doc.FreshnessGaps)
	for _, i := range doc.Items {
		state := "新鲜"
		switch i.Freshness {
		case "stale":
			state = "已过期"
		case "reused":
			state = "复用"
		}
		fmt.Fprintf(w, "%s %s　%s %s %s　%s（%s）", i.Role, i.Port, label, summaryScore(i), doc.Unit, i.ObservedAt.Format(time.RFC3339), state)
		if i.WindowSeconds > 0 {
			fmt.Fprintf(w, "　统计窗口 %g 秒", i.WindowSeconds)
		}
		fmt.Fprintf(w, "\n  站点 %s\n  设备 %s\n", i.SiteKey, i.DeviceKey)
	}
	a.printContinuation(page, doc.Cursor)
}

func summaryScore(i workflow.TelemetrySummaryItem) string {
	switch {
	case i.Delta != nil:
		return strconv.FormatUint(*i.Delta, 10)
	case i.Change != nil:
		return strconv.FormatFloat(*i.Change, 'f', -1, 64)
	case i.Counter != nil:
		return strconv.FormatUint(*i.Counter, 10)
	default:
		return strconv.FormatFloat(*i.Gauge, 'f', -1, 64)
	}
}

func (a *app) printSummaryGaps(label string, gaps map[string]int) {
	for _, code := range slices.Sorted(maps.Keys(gaps)) {
		var reason string
		switch code {
		case "inherited":
			reason = "继承历史值，本轮未重新采集"
		case "invalid_evidence_time":
			reason = "观测时间无效"
		case "not_requested":
			reason = "本轮未请求"
		case "partial":
			reason = "采集或解析不完整"
		case "observation_failed":
			reason = "采集或解析失败"
		case "unrecognized_port":
			reason = "无法安全识别端口名"
		case "ports_missing":
			reason = "未发现物理口或聚合口"
		case "stale":
			reason = "观测已过期"
		case "reused":
			reason = "沿用之前的观测"
		case "counter_reset":
			reason = "计数器回退或清零"
		case "previous_out_of_scope":
			reason = "对照批次不在筛选范围内"
		default:
			reason = atomicGapText(strings.TrimPrefix(code, "previous_"))
		}
		fmt.Fprintf(a.out(), "%s %d 项　%s（%s）\n", label, gaps[code], reason, code)
	}
}
