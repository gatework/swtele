package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele/internal/bootstrap"
)

type doctorCheck struct {
	Code string `json:"code"`
	Hint string `json:"hint"`
}

type doctorDocument struct {
	bootstrap.DoctorReport
	Checks []doctorCheck `json:"attention"`
}

func (a *app) doctorCmd() *cobra.Command {
	var age time.Duration
	var days int
	cmd := &cobra.Command{
		Use: "doctor", Short: "只读自检清单、台账时效、巡检决策、通知积压和存储",
		Long:    "检查当前环境的本地证据。接口新鲜度按本轮完整接口观测时间计算。巡检记录只说明最近决策，不能证明进程存活或通知送达。发现待核实项时仍返回自检结果。",
		Example: "  swtele doctor\n  swtele doctor --max-age 30m --retention-days 30 --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.batch != "" {
				return invalid("doctor 只检查当前环境，不能指定 --batch")
			}
			if cmd.Flags().Changed("max-age") && age <= 0 {
				return invalid("--max-age 需要正时长")
			}
			if cmd.Flags().Changed("retention-days") && (days < 1 || days > 36500) {
				return invalid("--retention-days 需要 1 到 36500 之间的天数")
			}
			r, err := a.openResources(cmd.Context(), bootstrap.Settings{Query: true, ReadOnly: true, ExistingInventory: true, NativeOnly: true})
			if err != nil {
				return err
			}
			report, err := r.Doctor(cmd.Context(), a.decisionTime(), age, days)
			if err != nil {
				return err
			}
			doc := doctorDocument{DoctorReport: report, Checks: doctorChecks(report)}
			if a.json {
				return a.writeQuery(doc)
			}
			a.printDoctor(doc)
			return nil
		},
	}
	cmd.Flags().DurationVar(&age, "max-age", 0, "本轮接口观测有效期，默认使用环境运行态有效期")
	cmd.Flags().IntVar(&days, "retention-days", 0, "扫描历史并预览早于指定天数的告警决策容量，不执行清理")
	return cmd
}

func doctorChecks(r bootstrap.DoctorReport) []doctorCheck {
	out := []doctorCheck{}
	add := func(code, hint string) { out = append(out, doctorCheck{Code: code, Hint: hint}) }
	l, a := r.Ledger, r.Alerts
	if r.Inventory == 0 {
		add("inventory_empty", "未发现清单成员，请核对环境和 inventory list。")
	}
	if r.Unsupported > 0 {
		add("unsupported", "部分清单成员无遥测解码器，请核对平台。")
	}
	if l.Batch == "" {
		add("ledger_missing", "尚无台账，请核对环境、采集和发布记录。")
	} else {
		if l.Changed+l.Missing > 0 {
			add("inventory_drift", "清单与台账不一致，请检查设备替换和采集范围。")
		}
		if l.InterfaceGaps > 0 || l.Devices == 0 {
			add("interface_gaps", "接口证据不足，请核对本轮范围及失败回执。")
		}
		if l.InvalidTime > 0 {
			add("invalid_time", "接口时间缺失或在未来，请核对采集端时钟。")
		}
		if l.Stale > 0 {
			add("stale", "存在过期接口观测，请核实巡检频率和最近一次有效采集。")
		}
	}
	if a.Last == nil {
		add("no_watch", "没有巡检决策。如需连续检查，请核实 watch 的运行安排。")
	} else if a.Last.Batch != l.Batch || a.Last.Passive != (r.Mode != "active") {
		add("watch_differs", "最新巡检与当前批次或模式不同，请按巡检批次回查决策。")
	}
	if a.Pending > a.InFlight {
		add("pending", "正式队列有待投递项，请核对通知路由、接收端和正式巡检状态。")
	}
	return out
}

func (a *app) printDoctor(d doctorDocument) {
	out := a.out()
	l, s := d.Ledger, d.Alerts
	fmt.Fprintf(out, "环境 %s　自检时间 %s　通知模式 %s\n", term.SingleLine(d.Environment), d.CheckedAt.Format(time.RFC3339), d.Mode)
	fmt.Fprintf(out, "清单 %d 台，未支持平台 %d 台，台账缺少 %d 台，身份变化 %d 台\n", d.Inventory, d.Unsupported, l.Missing, l.Changed)
	if l.Batch != "" {
		fmt.Fprintf(out, "最新台账 %s　%s　本轮未观测 %d 台\n", term.SingleLine(l.Batch), l.PublishedAt.Format(time.RFC3339), l.Unobserved)
		fmt.Fprintf(out, "接口时效（%s） 有效 %d/%d 台，覆盖不足 %d 台，过期 %d 台，时间异常 %d 台\n", l.MaxAge, l.Fresh, l.Devices, l.InterfaceGaps, l.Stale, l.InvalidTime)
		if !l.Newest.IsZero() {
			fmt.Fprintf(out, "完整接口观测时间 %s 至 %s\n", l.Oldest.Format(time.RFC3339), l.Newest.Format(time.RFC3339))
		}
	}
	if w := s.Last; w != nil {
		mode := "正式"
		if w.Passive {
			mode = "影子"
		}
		fmt.Fprintf(out, "最近巡检决策（%s） %s　%s\n", mode, term.SingleLine(w.Batch), w.At.Format(time.RFC3339))
		fmt.Fprintf(out, "问题 %d 项，独立 %d，合并 %d，关联 %d，折叠 %.1f%%，重复 %d，本批静默命中 %d，恢复 %d\n",
			w.Raw, w.Independent, w.Grouped, w.Inhibited, 100*w.FoldFraction, w.Repeated, w.SilenceHits, w.Resolved)
	}
	fmt.Fprintf(out, "正式队列共 %d 条待投递路由，其中投递中 %d，失败待重试 %d，租约过期 %d\n", s.Pending, s.InFlight, s.Failed, s.Expired)
	fmt.Fprintf(out, "环境数据库逻辑大小 %d 字节\n", s.DatabaseBytes)
	if p := s.Retention; p != nil {
		fmt.Fprintf(out, "仅预览，不清理。按内容估算字节数，决策（%d 轮）%d，链路证据 %d，活动状态 %d，投递记录 %d\n",
			p.Rounds, p.DecisionBytes, p.ProofBytes, p.ActiveBytes, p.OutboxBytes)
		fmt.Fprintf(out, "静默 %d 次，撤销 %d 次，命中 %d 次，审计内容 %d 字节\n", p.Silences, p.Cancellations, p.Hits, p.AuditBytes)
		fmt.Fprintf(out, "%s 之前 %d 轮，受保护 %d 轮，其余决策内容 %d 字节。所有审计保留。\n",
			p.Cutoff.Format(time.RFC3339), p.Older, p.Protected, p.HistoricalBytes)
	}
	for _, c := range d.Checks {
		fmt.Fprintf(out, "· %s\n", c.Hint)
	}
}
