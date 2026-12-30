package cli

import (
	"fmt"
	"math"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/capacity"
)

func (a *app) capacityCmd() *cobra.Command {
	var days, freeBelow int
	var hot float64
	var detail bool
	var o outFlags
	cmd := &cobra.Command{
		Use: "capacity [选择器...]", Aliases: []string{"容量"}, Short: shortCapacity,
		Example: "  swtele capacity                    # 每台设备的端口使用与回收候选\n" +
			"  swtele capacity --free-below 4     # 空闲口不足、需要扩容的设备\n" +
			"  swtele capacity SW01 --detail      # 列出回收候选与热点口",
		RunE: func(cmd *cobra.Command, args []string) error {
			if math.IsNaN(hot) || math.IsInf(hot, 0) || hot <= 0 {
				return invalid("--hot 需要大于零的有限百分比")
			}
			s, err := a.session(cmd, args, false)
			if err != nil {
				return err
			}
			opts := capacity.Options{IdleDays: days, HotPercent: hot, MaxSkew: s.v.Manifest.ObservationSkew}
			rows := make([]capacity.Summary, 0, len(s.devs))
			round := s.v.Manifest.Round()
			for _, d := range s.devs {
				if !s.runtime {
					coverage := round.Coverage(d)
					opts.Coverage = &coverage
				}
				sum := capacity.Device(d, opts)
				if cmd.Flags().Changed("free-below") && sum.Spare >= freeBelow {
					continue
				}
				rows = append(rows, sum)
			}
			if len(rows) > 0 && (detail || len(s.devs) == 1 && a.human(&o)) && a.outputFormat(o.format) != "json" {
				return a.capacityDetail(&o, s, rows, days)
			}
			t := &report.Table{Columns: []string{"设备", "物理口", "up", "down", "空闲候选", "管理关闭", "其他或未知", "回收候选", "热点", "利用率"}}
			var phys, up, idle int
			for _, c := range rows {
				t.Add(c.Device, strconv.Itoa(c.Physical), strconv.Itoa(c.Up), strconv.Itoa(c.Down), strconv.Itoa(c.Spare), strconv.Itoa(c.Disabled), strconv.Itoa(c.Other),
					strconv.Itoa(len(c.Idle)), strconv.Itoa(len(c.Hot)), percent(float64(c.Up)*100/float64(max(c.Physical, 1))))
				phys, up, idle = phys+c.Physical, up+c.Up, idle+len(c.Idle)
			}
			return emitRows(a, &o, "端口容量", t, rows, matched(len(rows), len(s.devs), "台设备"),
				fmt.Sprintf("合计：物理口 %d，up %d（%s），回收候选 %d（管理关闭的端口不计入）", phys, up, percent(float64(up)*100/float64(max(phys, 1))), idle),
				s.dataNote())
		},
	}
	cmd.Flags().IntVar(&days, "idle-days", 30, flagIdleDays)
	cmd.Flags().Float64Var(&hot, "hot", 70, flagHot)
	cmd.Flags().IntVar(&freeBelow, "free-below", 0, flagFreeBelow)
	cmd.Flags().BoolVar(&detail, "detail", false, flagDetail)
	o.add(cmd, 300)
	return cmd
}

func (a *app) capacityDetail(o *outFlags, s *session, rows []capacity.Summary, days int) error {
	t := &report.Table{Columns: []string{"设备", "端口", "类别", "说明", "描述", "待核实"}}
	for _, c := range rows {
		for _, i := range c.Idle {
			what := "设备未记录链路变化"
			if !i.Never {
				what = since(i.Since) + "变为 down"
			}
			t.Add(c.Device, i.Port, "回收候选", what, dash(i.Desc), idleReviewText(i.Gaps))
		}
		for _, h := range c.Hot {
			t.Add(c.Device, h.Port, "热点", fmt.Sprintf("利用率 %s（%s）", percent(h.Percent), speed(swtele.Some(h.Speed))), dash(h.Desc), "-")
		}
	}
	notes := []string{fmt.Sprintf("回收候选为 down 至少 %d 天或设备未记录链路变化的端口，回收前须核对业务预留和接线", days)}
	if len(rows) == 1 {
		c := rows[0]
		notes = append(notes, fmt.Sprintf("%s：物理口 %d，up %d，down %d（其中空闲候选 %d），管理关闭 %d，其他或未知 %d", c.Device, c.Physical, c.Up, c.Down, c.Spare, c.Disabled, c.Other))
	}
	return a.emit(o, "端口容量明细", t, rows, append(notes, s.dataNote())...)
}
