package cli

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func (a *app) historyCmd() *cobra.Command {
	var window dateRange
	var o outFlags
	cmd := &cobra.Command{
		Use: "history <IP|MAC>", Aliases: []string{"轨迹"}, Short: shortHistory, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := a.resources(cmd.Context(), true, true)
			if err != nil {
				return err
			}
			clk := clock{loc: r.Location}
			ip, mac := "", ""
			if a, err := netip.ParseAddr(args[0]); err == nil {
				ip = a.Unmap().String()
			} else if m, err := swtele.ParseMAC(args[0]); err == nil {
				mac = m.String()
			} else {
				return invalid("无法识别的 IP 或 MAC 地址：%s", args[0])
			}
			if window.active() {
				return a.attachmentWindow(cmd, r, window, ip, mac, &o)
			}
			recs, err := r.EndpointRecords(cmd.Context(), a.batch, ip, mac)
			if err != nil {
				return err
			}
			if len(recs) == 0 && !a.json {
				fmt.Fprintln(a.out(), "没有该终端的接入记录")
				return nil
			}
			t := &report.Table{Columns: []string{"IP", "MAC", "接入设备", "端口", "VLAN", "接入自", "首次出现", "最近出现"}}
			for _, rec := range recs {
				t.Add(rec.IP, rec.MAC, rec.Place.Device, rec.Place.Port, strconv.Itoa(rec.Place.VLAN), clk.time(rec.Place.Since), clk.time(rec.First), clk.time(rec.Last))
				if a.outputFormat(o.format) == "json" {
					continue
				}
				for _, m := range rec.Moves {
					t.Add("", "  此前", m.Device, m.Port, strconv.Itoa(m.VLAN), clk.time(m.Since), "", "")
				}
			}
			return emitRows(a, &o, "终端轨迹", t, recs, "时间均为 "+clk.zone())
		},
	}
	window.flags(cmd)
	o.add(cmd, 0)
	return cmd
}

var changeText = map[delta.Kind]string{
	delta.ConfigPort: "端口配置",
	delta.PortState:  "端口状态", delta.PortSpeed: "端口速率",
	delta.PortDesc: "端口描述", delta.OpticsSwapped: "光模块", delta.Neighbor: "邻居", delta.Peer: "路由邻居",
	delta.StackRole: "堆叠", delta.Aggregate: "聚合成员", delta.VLAN: "VLAN", delta.Version: "软件版本",
}

var opText = map[string]string{"added": "新增", "removed": "删除", "changed": "变化"}

var configFieldText = map[string]string{
	"admin": "管理状态", "mode": "模式", "pvid": "PVID", "allowed": "允许 VLAN", "aggregate": "聚合归属",
}

// changeCells keeps the live and archived table views of a change identical.
func changeCells(c delta.Change) (op, key string) {
	op, key = opText[string(c.Op)], dash(c.Key)
	if c.Kind != delta.ConfigPort {
		return op, key
	}
	key = c.Port + " " + cmp.Or(configFieldText[c.Field], c.Field)
	var edits []string
	if c.Added != "" && c.Added != "none" {
		edits = append(edits, "新增 "+c.Added)
	}
	if c.Removed != "" && c.Removed != "none" {
		edits = append(edits, "移除 "+c.Removed)
	}
	return cmp.Or(strings.Join(edits, "，"), op), key
}

func (a *app) diffCmd() *cobra.Command {
	var kinds []string
	var o outFlags
	cmd := &cobra.Command{
		Use: "diff [旧批次] [新批次]", Short: shortDiff, Args: cobra.MaximumNArgs(2),
		Example: "  swtele ledger diff                 # 最新批次与上一批次\n  swtele ledger diff --kind config_port\n  swtele ledger diff --kind port_state --kind neighbor",
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := a.resources(cmd.Context(), true, true)
			if err != nil {
				return err
			}
			from, to := "", a.batch
			if len(args) > 0 {
				from = args[0]
			}
			if len(args) > 1 {
				if to != "" && to != args[1] {
					return invalid("--batch 与目标批次冲突")
				}
				to = args[1]
			}
			var requested []delta.Kind
			for _, name := range kinds {
				kind := delta.Kind(name)
				if _, ok := changeText[kind]; !ok {
					return invalid("未知变化类型 %q", name)
				}
				requested = append(requested, kind)
			}
			sel, err := deviceSelector(cmd)
			if err != nil {
				return err
			}
			result, err := r.App.Changes(cmd.Context(), from, to, requested, sel)
			if errors.Is(err, workflow.ErrNoPrevious) {
				return fmt.Errorf("批次 %s 之前没有可比较的批次", result.To)
			}
			if err != nil {
				return friendly(err)
			}
			return a.emitComparison(&o, result)
		},
	}
	cmd.Flags().StringSliceVar(&kinds, "kind", nil, flagChangeKind)
	o.add(cmd, 300)
	return selectable(cmd)
}

func (a *app) emitComparison(o *outFlags, result delta.Comparison) error {
	changes, fromB, toB := result.Changes, result.From, result.To
	if len(result.Gaps) == 0 && len(changes) == 0 && a.outputFormat(o.format) == "table" {
		fmt.Fprintf(a.out(), "%s → %s：无变化\n", fromB, toB)
		return nil
	}
	byKind := map[delta.Kind]int{}
	t := &report.Table{Columns: []string{"设备", "类别", "变化", "对象", "之前", "之后"}}
	for _, c := range changes {
		byKind[c.Kind]++
		op, key := changeCells(c)
		t.Add(c.Device, changeText[c.Kind], op, key, dash(c.Before), dash(c.After))
	}
	for _, g := range result.Gaps {
		t.Add(g.Mgmt, cmp.Or(changeText[g.Kind], string(g.Dimension)), "不可比较", strings.TrimSpace(g.Key+" "+gapText(g.Reason)), g.Batch, "")
		a.readErr = errors.New("批次存在不可比较的观测")
	}
	if a.outputFormat(o.format) == "json" && (o.sort != "" || o.paged()) {
		shown, err := comparisonPage(o, t, result)
		if err != nil {
			return err
		}
		return a.writePage(o, len(t.Rows), shown)
	}
	var sum []string
	for _, k := range slices.SortedFunc(maps.Keys(byKind), func(x, y delta.Kind) int { return cmp.Compare(byKind[y], byKind[x]) }) {
		sum = append(sum, fmt.Sprintf("%s %d", changeText[k], byKind[k]))
	}
	return a.emit(o, "批次变化", t, result, fmt.Sprintf("%s → %s：共 %d 处变化（%s）", fromB, toB, len(changes), strings.Join(sum, "，")))
}

// comparisonPage keeps the two released JSON arrays while paging the same rows as the table.
func comparisonPage(o *outFlags, t *report.Table, result delta.Comparison) (delta.Comparison, error) {
	order := make([]int, len(t.Rows))
	for i := range order {
		order[i] = i
	}
	page, err := selectedRows(o, t, order)
	if err != nil {
		return delta.Comparison{}, err
	}
	out := delta.Comparison{From: result.From, To: result.To, Changes: []delta.Change{}, Gaps: []delta.Gap{}}
	for _, i := range page {
		if i < len(result.Changes) {
			out.Changes = append(out.Changes, result.Changes[i])
		} else {
			out.Gaps = append(out.Gaps, result.Gaps[i-len(result.Changes)])
		}
	}
	return out, nil
}

func gapText(reason string) string {
	switch reason {
	case "out_of_scope":
		return "未纳入本次范围"
	case "observation_failed", "failed":
		return "观测失败"
	case "identity_changed":
		return "设备身份或配置视图已变更"
	case "config_missing":
		return "缺少结构化配置"
	case "config_time_unknown":
		return "配置采集时间缺失或不可信"
	case "config_time_not_advanced":
		return "配置采集时间未推进"
	case "config_reused":
		return "本批仅复用此前采集的配置"
	case "config_port_missing":
		return "缺少端口配置"
	case "config_port_conflict":
		return "端口别名冲突"
	case "invalid_config_port":
		return "配置端口名称无法识别"
	case "unsupported":
		return "平台不支持"
	case "partial":
		return "观测不完整"
	case "not_requested":
		return "未采集该维度"
	case "missing_sample":
		return "缺少该项测量"
	case "policy_changed":
		return "两批判定策略不同"
	case "missing_time":
		return "缺少维度采集时间"
	case "not_newer":
		return "本次采样时间未推进"
	case "reused_sample":
		return "复用了此前采集的样本"
	case "rate_window_incomparable":
		return "速率窗口不一致或未知"
	default:
		return "缺少可比较的观测"
	}
}

func (a *app) batchesCmd() *cobra.Command {
	var window dateRange
	var archive bool
	var o outFlags
	cmd := &cobra.Command{
		Use: "list", Short: shortBatches, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.batch != "" && !archive && !window.active() {
				return invalid("ledger list 使用 --batch 过滤时需要 --archive 或时间范围")
			}
			r, err := a.resources(cmd.Context(), true, true)
			if err != nil {
				return err
			}
			if archive || window.active() {
				return a.archivedBatches(cmd, r, window, &o)
			}
			clk := clock{loc: r.Location}
			list, err := r.App.Ledgers.BatchesContext(cmd.Context())
			if err != nil {
				return err
			}
			latest, err := r.App.Ledgers.Latest(cmd.Context())
			if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
				return err
			}
			t := &report.Table{Columns: []string{"批次", "时间", "设备", "物理端口（up/总数）", "失败", "来源", "最新"}}
			data := []ledger.Summary{}
			for _, b := range slices.Backward(list) {
				m, err := r.App.Ledgers.Manifest(cmd.Context(), b)
				if err != nil {
					if cmd.Context().Err() != nil {
						return err
					}
					data = append(data, ledger.Summary{Batch: b, At: m.At, Latest: b == latest, Error: "manifest_unavailable"})
					t.Add(b, clk.time(m.At), "-", "-", "-", "批次清单不可读", "-")
					a.readErr = errors.Join(a.readErr, err)
					continue
				}
				src := dash(m.Source)
				switch {
				case m.SnapshotID != "":
					src = m.SnapshotID
				case m.Parent != "":
					src = "派生自 " + m.Parent
				}
				mark := ""
				if b == latest {
					mark = "是"
				}
				s := m.Summary(latest)
				t.Add(b, clk.time(m.At), strconv.Itoa(s.Devices), fmt.Sprintf("%d/%d", s.PortsUp, s.Ports), strconv.Itoa(s.Failed), src, mark)
				data = append(data, s)
			}
			return emitRows(a, &o, "台账批次", t, data, "时间均为 "+clk.zone())
		},
	}
	window.flags(cmd)
	cmd.Flags().BoolVar(&archive, "archive", false, "查看已索引的全部批次和明细保留状态")
	o.add(cmd, 0)
	return cmd
}
