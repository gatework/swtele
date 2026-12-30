package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

func (a *app) telemetryCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "telemetry", Short: "只读查询遥测目录、覆盖盲区与指标分布"}
	cmd.AddCommand(a.telemetryCatalogCmd(), a.telemetryCoverageCmd(), a.telemetrySummaryCmd())
	return cmd
}

// Bind continuation to the filtered, ordered result before slicing. No
// wall-clock timestamp enters the digest unless it changes the evidence.
func telemetryCursor(input string, offset, limit int, data any) (string, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return "", invalid("每页需要 1 到 100 项，偏移量不能为负数")
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	cursor := string(evidence.DigestOf(raw))
	if (offset > 0 || input != "") && input != cursor {
		return "", staleDutyPage()
	}
	return cursor, nil
}

func (a *app) evidenceWindow(r *bootstrap.Resources) workflow.EvidenceWindow {
	ttl := nboot.DefaultRuntimeTTL
	if r.Environment != nil {
		ttl = cmp.Or(r.Environment.RuntimeTTL, ttl)
	}
	w := workflow.EvidenceWindow{Now: a.decisionTime(), TTL: map[evidence.Dimension]time.Duration{}}
	for _, dim := range workflow.TelemetryDimensions() {
		w.TTL[dim] = patrolTTL(r.Environment, dim, ttl)
	}
	return w
}

type fleetPage struct {
	outFlags
	cursor, site string
}

func (o *fleetPage) flags(cmd *cobra.Command) {
	o.command = cmd
	f := cmd.Flags()
	f.StringVar(&o.site, "site-key", "", "站点稳定键，未标记站点为 unknown")
	f.IntVar(&o.limit, "limit", 20, "每页 1 到 100 项")
	f.IntVar(&o.offset, "offset", 0, "跳过条数，续页需提供 --cursor")
	f.StringVar(&o.cursor, "cursor", "", "沿用首页的结果指纹")
	addFormats(cmd, &o.format, "text", "text", "json")
}

func (o *fleetPage) validate() error {
	if o.command.Flags().Changed("site-key") && !workflow.ValidSiteKey(o.site) {
		return invalid("请指定有效的站点键")
	}
	if o.limit < 1 || o.limit > 100 || o.offset < 0 || o.offset > 0 && o.cursor == "" {
		return invalid("每页 1 到 100 项，续页需提供 --cursor")
	}
	return nil
}

func (a *app) telemetryCoverageCmd() *cobra.Command {
	var o fleetPage
	var f workflow.TelemetryFilter
	var dim string
	cmd := &cobra.Command{Use: "coverage", Short: "按站点、角色和维度定位遥测盲区，区分失败、复用和未请求", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := o.validate(); err != nil {
			return err
		}
		f.Dimension, f.SiteKey = evidence.Dimension(dim), o.site
		flags := cmd.Flags()
		if flags.Changed("dimension") && !slices.Contains(workflow.TelemetryDimensions(), f.Dimension) || flags.Changed("device-key") && !evidence.Digest(f.DeviceKey).Valid() ||
			flags.Changed("role") && workflow.PublicRole(f.Role) != f.Role || a.batch != "" && !bootstrap.ValidEvidenceID(a.batch) {
			return invalid("请核对维度、角色、设备键和批次")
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
		doc, err := v.CoverageBySite(ctx, f, a.evidenceWindow(r))
		if err != nil {
			return err
		}
		doc.Cursor, err = telemetryCursor(o.cursor, o.offset, o.limit, doc)
		if err != nil {
			return err
		}
		start, end, page := o.page(doc.Total, false)
		doc.Items = doc.Items[start:end]
		if a.outputFormat(o.format) == "json" {
			return a.invocation.WriteResult(doc, map[string]any{"batch": doc.Batch, "page": page})
		}
		fmt.Fprintf(a.out(), "台账 %s　目标 %d 台　缺口 %d 项\n", doc.Batch, doc.Targets, doc.Gaps)
		for _, g := range doc.Items {
			fmt.Fprintf(a.out(), "%s  %s  %s  新鲜 %d/%d\n", g.SiteKey, g.Role, g.Dimension, g.Fresh, g.Targets)
			a.printSummaryGaps("  缺口", g.Gaps)
		}
		a.printContinuation(page, doc.Cursor)
		return nil
	}}
	o.flags(cmd)
	cmd.Flags().StringVar(&dim, "dimension", "", "维度 ID，见 telemetry catalog")
	cmd.Flags().StringVar(&f.Role, "role", "", "规范角色")
	cmd.Flags().StringVar(&f.DeviceKey, "device-key", "", "设备稳定键")
	return cmd
}

func (a *app) printContinuation(page pageMetadata, cursor string) {
	if page.NextOffset > 0 {
		fmt.Fprintf(a.out(), "下一页沿用筛选条件并添加 --offset %d --cursor %s\n", page.NextOffset, cursor)
	}
}

func (a *app) bindFleetActions(r *bootstrap.Resources, actions []workflow.Action) {
	if a.env.boundEnvironment != nil || r.Environment == nil {
		return
	}
	for _, action := range actions {
		action.Arguments["environment"] = r.Environment.Name
	}
}
