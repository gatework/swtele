package cli

import (
	"cmp"
	"errors"
	"fmt"

	"strconv"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/spf13/cobra"

	"github.com/gatework/swtele/internal/bootstrap"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/report"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"

	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// publishedError preserves the machine-readable result after the commit point.
func (a *app) publishedError(err error, result, freshness any) error {
	if a.json {
		return errors.Join(err, a.invocation.WriteResult(result, freshness))
	}
	return err
}

func (a *app) buildCmd() *cobra.Command {
	var snapshotID, configs, forwarding string
	cmd := &cobra.Command{Use: "build --snapshot ID", Short: "从环境的固定运行态快照生成台账批次",
		Args: cobra.MatchAll(cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("forwarding") && forwarding == "" {
				return invalid("--forwarding 需要转发表文件路径")
			}
			return a.validateLedgerSources(snapshotID, configs, cmd.Flags().Changed("config-snapshot"))
		}),
		Example: "  swtele ledger build --snapshot ID --select site=hq",
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := a.openResources(cmd.Context(), bootstrap.Settings{Query: true, Pinned: true})
			if err != nil {
				return err
			}
			if r.Environment == nil {
				return invalid("ledger build 需要设备环境，请指定 --environment")
			}
			sel, err := deviceSelector(cmd)
			if err != nil {
				return err
			}
			res, err := r.BuildLedger(cmd.Context(), snapshotID, configs, forwarding, sel)
			result := struct {
				SnapshotID       string          `json:"snapshot_id"`
				ConfigSnapshotID string          `json:"config_snapshot_id,omitempty"`
				Batch            *ledger.Summary `json:"batch,omitempty"`
				Decoded          int             `json:"decoded"`
				Configured       int             `json:"configured"`
				Failed           []string        `json:"failed,omitempty"`
				Partial          []string        `json:"partial,omitempty"`
				Unsupported      []string        `json:"unsupported,omitempty"`
			}{SnapshotID: snapshotID, ConfigSnapshotID: configs, Decoded: res.Decoded, Configured: res.Configured, Failed: res.Failed, Partial: res.Manifest.Partial, Unsupported: res.Unsupported}
			if res.Manifest.Batch != "" {
				summary := res.Manifest.Summary(res.Manifest.Batch)
				result.Batch = &summary
			}
			if err != nil {
				if res.Manifest.Batch != "" || len(res.Failed)+len(res.Unsupported) > 0 {
					return a.publishedError(err, result, nil)
				}
				return err
			}
			if len(res.Failed)+len(res.Unsupported)+len(res.Manifest.Partial) > 0 {
				a.readErr = errors.New("快照中部分设备的证据不完整")
			}
			if a.json {
				return a.invocation.WriteResult(result, nil)
			}
			fmt.Fprintf(a.out(), "批次 %s：解析 %d 台设备（其中 %d 台叠加了配置），暂不支持的平台 %d 台，失败 %d 台\n",
				res.Manifest.Batch, res.Decoded, res.Configured, len(res.Unsupported), len(res.Failed))
			for _, h := range res.Manifest.Partial {
				fmt.Fprintf(a.out(), "  部分观测：%s\n", h)
			}
			for _, h := range res.Failed {
				fmt.Fprintf(a.out(), "  未解析：%s\n", h)
			}
			fmt.Fprintf(a.out(), "终端：%d 个定位到接入口，%d 个较上批次迁移\n", res.Endpoints, len(res.Moves))
			for n, m := range res.Moves {
				if n == 20 {
					fmt.Fprintf(a.out(), "  ……另有 %d 个\n", len(res.Moves)-20)
					break
				}
				fmt.Fprintf(a.out(), "  %s %s：%s %s → %s %s\n", m.IP, m.MAC, m.From.Device, m.From.Port, m.To.Device, m.To.Port)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&snapshotID, "snapshot", "", "环境中的运行态快照 ID")
	cmd.Flags().StringVar(&configs, "config-snapshot", "", "用于叠加配置的固定配置快照 ID")
	cmd.Flags().StringVar(&forwarding, "forwarding", "", "可选的 IPv4/IPv6 运行转发表 JSON 文件，随批次冻结")
	return selectable(cmd)
}

func (a *app) validateLedgerSources(runtimeID, configID string, hasConfig bool) error {
	if runtimeID == "" || a.batch != "" {
		return invalid("ledger build 需要 --snapshot ID，且与 --batch 冲突")
	}
	if err := ncli.ValidateSnapshotID(runtimeID); err != nil {
		return err
	}
	if hasConfig {
		return ncli.ValidateSnapshotID(configID)
	}
	return nil
}

func (a *app) reportCmd() *cobra.Command {
	var format, sev, export string
	cmd := &cobra.Command{
		Use: "report [选择器...]", Aliases: []string{"报表"}, Short: shortReport,
		RunE: func(cmd *cobra.Command, args []string) error {
			fileFormat, err := reportFileFormat(export)
			if err != nil {
				return err
			}
			floor, err := parseSeverity(cmp.Or(sev, "medium"))
			if err != nil {
				return err
			}
			s, err := a.session(cmd, args, true)
			if err != nil {
				return err
			}
			res, err := s.assess(cmd.Context())
			if err != nil {
				return err
			}
			threshold, err := parseSeverity(a.failOn)
			if err != nil {
				return err
			}
			a.thresholdHit = threshold != assess.SeverityUnset && len(filter(res, threshold, "")) > 0
			doc := summary(s, res, floor)
			if a.env.exportOut != nil {
				if err := renderReport(a.env.exportOut, a.env.exportFormat, doc, a.freshness); err != nil {
					return err
				}
			}
			if export != "" {
				if err := exportReport(cmd.Context(), export, fileFormat, doc, a.freshness, ncli.Outcome(a.readErr != nil, a.thresholdHit)); err != nil {
					return err
				}
				if !a.quiet && !a.json {
					fmt.Fprintln(cmd.ErrOrStderr(), "报表文件", term.SingleLine(export))
				}
			}
			return renderReport(a.out(), a.outputFormat(format), doc, a.freshness)
		},
	}
	cmd.Flags().StringVar(&export, "export", "", "同时保存报表（.txt、.md、.json）")
	cmd.Flags().StringVar(&a.failOn, "fail-on", "", "存在达到该严重级的发现时返回 3")
	addFormats(cmd, &format, "text", "text", "json", "markdown")
	cmd.Flags().StringVar(&sev, "severity", "", flagSev)
	return cmd
}

func summary(s *session, res []workflow.DeviceAssessment, floor assess.Severity) report.Document {
	v := s.v
	var phys, up, optics, arp, macs int
	for _, d := range s.devs {
		for _, i := range d.Interfaces.All() {
			if i.Kind == swtele.KindPhysical {
				phys++
				if i.Up() {
					up++
				}
			}
			if i.Optics != nil && i.Optics.Present {
				optics++
			}
		}
		arp += len(d.L3.ARP)
		macs += len(d.L2.MACs)
	}
	stats := map[topology.State]int{}
	for _, r := range s.q.Links(s.devs) {
		stats[r.Link.State]++
	}
	fs := filter(res, floor, "")
	byRule := ruleSummary(fs)
	detail := &report.Table{Columns: []string{"级别", "设备", "对象", "问题", "说明"}}
	for _, x := range fs {
		detail.Add(severityText[x.Severity], x.Subject.Parts()[0].Key, subjectText(x.Subject, true), x.Title, x.Detail)
	}
	return report.Document{
		Title:     "网络运行态台账报告（" + s.sourceLabel() + "）",
		Generated: v.Ledger.At.In(s.clk.loc),
		Summary: []report.KV{
			{Key: "设备", Value: strconv.Itoa(len(s.devs))},
			{Key: "物理端口", Value: fmt.Sprintf("%d（up %d，利用率 %.0f%%）", phys, up, float64(up)*100/float64(max(phys, 1)))},
			{Key: "光模块", Value: strconv.Itoa(optics)},
			{Key: "互联链路", Value: fmt.Sprintf("双向 %d，单向 %d，共享网段 %d，非受管邻居 %d，对端未观测 %d", stats[topology.Confirmed], stats[topology.OneWay], stats[topology.Shared], stats[topology.Unmanaged], stats[topology.Unobserved])},
			{Key: "ARP / MAC", Value: fmt.Sprintf("%d / %d", arp, macs)},
			{Key: "风险发现（" + severityText[floor] + "级及以上）", Value: strconv.Itoa(len(fs))},
			{Key: "数据", Value: s.dataNote()},
		},
		Sections: []report.Section{
			{Title: "按问题汇总", Table: byRule},
			{Title: "风险明细", Table: detail},
		},
	}
}
