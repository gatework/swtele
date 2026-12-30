package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/report"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

// A fleet-wide maintenance command cannot be restricted to a single batch.
func archiveAllBatches(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("batch") {
		return invalid("%s 处理全部保留批次，请移除 --batch", cmd.CommandPath())
	}
	return nil
}

type dateRange struct{ from, to string }

func (w *dateRange) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&w.from, "from", "", "起始时间（含）")
	cmd.Flags().StringVar(&w.to, "to", "", "结束时间（不含）")
}
func (w *dateRange) times(zone *time.Location) (time.Time, time.Time, error) {
	start, err := queryTime(w.from, zone)
	if err != nil {
		return start, time.Time{}, err
	}
	end, err := queryTime(w.to, zone)
	if err == nil && !start.IsZero() && !end.IsZero() && !end.After(start) {
		err = invalid("结束时间必须晚于开始时间")
	}
	return start, end, err
}

func (a *app) backfillCmd() *cobra.Command {
	return &cobra.Command{Use: "backfill", Short: "从保留的台账恢复结构化历史", Args: cobra.NoArgs, PreRunE: archiveAllBatches, RunE: func(cmd *cobra.Command, _ []string) error {
		// Backfill uses the published identities and receipts. It must also
		// work while the live inventory and device credentials are offline.
		r, err := a.openResources(cmd.Context(), bootstrap.Settings{Pinned: true})
		if err != nil {
			return err
		}
		result, err := r.BackfillHistory(cmd.Context())
		if err != nil {
			return err
		}
		if a.json {
			return a.invocation.WriteResult(result, nil)
		}
		fmt.Fprintf(a.out(), "已补录 %d 个新批次，已修复 %d 个批次的终端索引，已是最新 %d 个批次\n", result.Indexed, result.Repaired, result.Skipped)
		return nil
	}}
}
func (a *app) pruneCmd() *cobra.Command {
	var preview bool
	cmd := &cobra.Command{Use: "prune", Short: "按保留策略清理历史数据", Args: cobra.NoArgs, PreRunE: archiveAllBatches, RunE: func(cmd *cobra.Command, _ []string) error {
		r, err := a.resources(cmd.Context(), preview, true)
		if err != nil {
			return err
		}
		counts, err := r.PruneHistory(cmd.Context(), a.env.Now(), preview)
		if err != nil {
			return err
		}
		kept, err := r.Archive().Counts(cmd.Context())
		if err != nil {
			return err
		}
		files, err := r.App.Ledgers.BatchesContext(cmd.Context())
		if err != nil {
			return err
		}
		kept.FileBatches = len(files)
		kept.ExternalPublications, err = r.ExternalPublicationCount(cmd.Context())
		if err != nil {
			return err
		}
		if preview {
			kept.FileBatches -= counts.FileBatches
			kept.Details -= counts.Details
			kept.ExternalPublications -= counts.ExternalPublications
			kept.Samples -= counts.Samples
			kept.Daily -= counts.Daily
			kept.Changes -= counts.Changes
			kept.Gaps -= counts.Gaps
			kept.Risks -= counts.Risks
			kept.Endpoints -= counts.Endpoints
		}
		if a.json {
			return a.invocation.WriteResult(struct {
				history.PruneResult
				Preview   bool                `json:"dry_run"`
				Retention history.Retention   `json:"retention"`
				Kept      history.PruneResult `json:"kept"`
			}{counts, preview, r.ArchiveRetention(), kept}, nil)
		}
		action, fill, remain := "已删除", "已补录或修复", "当前保留"
		if preview {
			action, fill, remain = "预计删除", "预计补录或修复", "预计保留"
		}
		p := r.ArchiveRetention()
		fmt.Fprintf(a.out(), "保留策略：明细及外部观测 %d 天，指标样本 %d 天，日汇总、变化及评估 %d 天，终端观测 %d 天\n", p.DetailDays, p.SampleDays, p.DailyDays, p.EndpointDays)
		fmt.Fprintf(a.out(), "%s %d 个批次\n", fill, counts.BackfillBatches)
		for _, line := range []struct {
			label  string
			counts history.PruneResult
		}{{action, counts}, {remain, kept}} {
			c := line.counts
			fmt.Fprintf(a.out(), "%s：文件批次 %d，外部观测 %d，明细批次 %d，指标样本 %d，日汇总 %d，变化 %d，无法比较 %d，评估 %d，终端观测 %d\n", line.label, c.FileBatches, c.ExternalPublications, c.Details, c.Samples, c.Daily, c.Changes, c.Gaps, c.Risks, c.Endpoints)
		}
		if preview && counts.BackfillBatches > 0 {
			fmt.Fprintln(a.out(), "预览统计现有索引，实际数量还会包含补录或修复的记录")
		}
		return nil
	}}
	cmd.Flags().BoolVar(&preview, "dry-run", false, "仅预览裁剪计数")
	return cmd
}

func factFilter(cmd *cobra.Command, ip, mac, device string, vlan int) (netip.Addr, swtele.MAC, error) {
	var addr netip.Addr
	var err error
	var hw swtele.MAC
	if ip != "" {
		addr, err = netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			return addr, hw, invalid("IP 地址无效")
		}
		addr = addr.Unmap()
	}
	if mac != "" {
		hw, err = swtele.ParseMAC(mac)
		if err != nil || hw.IsZero() {
			return addr, hw, invalid("MAC 地址无效")
		}
	}
	if !addr.IsValid() && hw.IsZero() && device == "" {
		return addr, hw, invalid("需要 --device、--ip 或 --mac")
	}
	if cmd.Flags().Changed("vlan") && (vlan < 1 || vlan > 4094) {
		return addr, hw, invalid("VLAN 应在 1 到 4094 之间")
	}
	return addr, hw, nil
}

func (a *app) archivedFactsCmd(kind string) *cobra.Command {
	var w dateRange
	var ip, mac, device, vrf string
	var vlan int
	var o outFlags
	cmd := &cobra.Command{Use: kind, Short: "查询设备基础表项及采集证据", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		addr, hw, err := factFilter(cmd, ip, mac, device, vlan)
		if err != nil {
			return err
		}
		r, err := a.resources(cmd.Context(), true, true)
		if err != nil {
			return err
		}
		from, to, err := w.times(r.Location)
		if err != nil {
			return err
		}
		batches, err := factBatches(cmd.Context(), r.Archive(), a.batch, from, to)
		if err != nil {
			return err
		}
		t, rows, tables, err := addressRows(cmd.Context(), r, batches, kind, device, vrf, vlan, addr, hw)
		if err != nil {
			return err
		}
		notes := []string{"按发布时间选择批次，表项采样时间按 " + r.Location.String() + " 显示"}
		notes = append(notes, a.addressCoverage(batches, tables)...)
		if kind == "fdb" && addr.IsValid() {
			notes = append(notes, "按同批 ARP 解析出的 MAC 查询 FDB")
		}
		return emitRows(a, &o, strings.ToUpper(kind)+" 表项", t, rows, notes...)
	}}
	w.flags(cmd)
	o.add(cmd, 100)
	cmd.Flags().StringVar(&ip, "ip", "", "查询 IP")
	cmd.Flags().StringVar(&mac, "mac", "", "查询 MAC")
	cmd.Flags().StringVar(&device, "device", "", "报告设备名称或管理地址")
	cmd.Flags().IntVar(&vlan, "vlan", 0, "本地 VLAN")
	if kind == "arp" {
		cmd.Flags().StringVar(&vrf, "vrf", "", "路由域")
	}
	return cmd
}

// addressCoverage keeps a missing observation distinguishable from a measured empty table.
func (a *app) addressCoverage(batches []history.Batch, tables []history.TableEvidence) []string {
	var expired []string
	counts := map[string]int{}
	for i := range tables {
		meta := &tables[i]
		counts[coverageText[meta.Coverage]]++
		if meta.Coverage != evidence.StatusComplete {
			a.readErr = errors.New("所选批次的基础表证据不完整")
		}
	}
	var notes []string
	if len(counts) > 0 {
		var status []string
		for _, key := range slices.Sorted(maps.Keys(counts)) {
			status = append(status, fmt.Sprintf("%s %d 批", key, counts[key]))
		}
		notes = append(notes, "所选设备的表覆盖情况："+strings.Join(status, "、"))
	}
	for _, b := range batches {
		if !b.Detail {
			expired = append(expired, b.Batch)
		}
	}
	if len(expired) > 0 {
		a.readErr = errors.New("所选批次的基础表证据不完整")
		notes = append(notes, fmt.Sprintf("所选范围有 %d 个批次的基础表明细已裁剪", len(expired)))
	}
	if len(tables) > 0 || len(expired) > 0 {
		a.freshness = &queryFreshness{Mode: "ledger", Tables: tables, Expired: expired}
	}
	return notes
}

func (a *app) historicalAnalysisCmd(risks bool) *cobra.Command {
	var w dateRange
	var gaps bool
	var kinds []string
	var o outFlags
	cmd := &cobra.Command{Use: "changes", Short: "查询已保存的批次变化", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		r, err := a.resources(cmd.Context(), true, true)
		if err != nil {
			return err
		}
		if err := validateChangeKinds(kinds); err != nil {
			return err
		}
		from, to, err := analysisWindow(cmd.Context(), r, a.batch, w)
		if err != nil {
			return err
		}
		if err := r.Archive().RequireAnalysis(cmd.Context(), a.batch, from, to); err != nil {
			return err
		}
		if risks {
			rows, err := r.Archive().Risks(cmd.Context(), from, to)
			if err != nil {
				return err
			}
			rows = slices.DeleteFunc(rows, func(row history.Risk) bool { return a.batch != "" && row.Batch != a.batch })
			return emitArchiveRisks(a, &o, rows)
		}
		if gaps {
			rows, err := r.Archive().Gaps(cmd.Context(), from, to)
			if err != nil {
				return err
			}
			return emitArchiveGaps(a, &o, rows, kinds)
		}
		rows, err := r.Archive().Changes(cmd.Context(), from, to)
		if err != nil {
			return err
		}
		rows = slices.DeleteFunc(rows, func(row history.Change) bool {
			return a.batch != "" && row.Batch != a.batch || len(kinds) > 0 && !slices.Contains(kinds, string(row.Kind))
		})
		t := &report.Table{Columns: []string{"基线", "批次", "设备", "类别", "变化", "对象", "之前", "之后"}}
		for _, row := range rows {
			op, key := changeCells(row.Change)
			t.Add(row.Previous, row.Batch, cmp.Or(row.Device, row.Mgmt), archiveChangeName(row.Kind), op, key, dash(row.Before), dash(row.After))
		}
		return emitRows(a, &o, "历史变化", t, rows, "记录保留归档时的判断。双方明细仍在时，可用 swtele ledger diff <旧批次> <新批次> 按当前规则复核。")
	}}
	if risks {
		cmd.Use = "history"
		cmd.Short = "查询当时的风险评估"
	} else {
		cmd.Flags().BoolVar(&gaps, "gaps", false, "仅列出无法比较的观测及原因")
		cmd.Example = "  swtele ledger changes --kind config_port\n  swtele ledger changes --kind config_port --gaps"
		cmd.Flags().StringSliceVar(&kinds, "kind", nil, flagChangeKind)
	}
	w.flags(cmd)
	o.add(cmd, 100)
	return cmd
}

func chineseScope(scope string) string {
	switch scope {
	case "observed":
		return "本轮观测"
	case "inherited":
		return "沿用上批"
	case "failed":
		return "采集失败"
	case "replayed":
		return "重放"
	default:
		return dash(scope)
	}
}
func chinesePolicy(source string) string {
	switch source {
	case "publication":
		return "发布时策略"
	case "backfill":
		return "补录时策略"
	default:
		return dash(source)
	}
}
func analysisWindow(ctx context.Context, r *bootstrap.Resources, batch string, window dateRange) (time.Time, time.Time, error) {
	if batch == "" {
		return window.times(r.Location)
	}
	if window.from != "" || window.to != "" {
		return time.Time{}, time.Time{}, invalid("--batch 与 --from/--to 不能组合")
	}
	b, ok, err := r.Archive().SelectBatch(ctx, batch, time.Time{})
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	if !ok {
		return time.Time{}, time.Time{}, invalid("未知批次 %s", batch)
	}
	return b.At, b.At.Add(time.Nanosecond), nil
}

// externalBatch selects the same immutable ledger for both indexed and unfiltered EVPN queries.
func (a *app) externalBatch(ctx context.Context, r *bootstrap.Resources, when time.Time) (string, error) {
	batch := a.batch
	if batch != "" && !when.IsZero() {
		return "", invalid("--batch 与 --at 不能同时使用")
	}
	b, ok, err := r.Archive().SelectBatch(ctx, batch, when)
	if err != nil {
		return "", err
	}
	if !ok {
		if batch != "" {
			return "", invalid("未知批次 %s", batch)
		}
		if when.IsZero() {
			return "", friendly(ledger.ErrNoBatch)
		}
		return "", nil
	}
	if !b.Detail {
		return "", &prunedBatchError{batch: b.Batch}
	}
	if a.json {
		a.freshness = &queryFreshness{Mode: "ledger", Batch: b.Batch}
	}
	return b.Batch, nil
}

type evpnFilter struct {
	origin, vrf, ip, mac, when string
	vni                        int
}

func (f evpnFilter) addresses() (netip.Addr, swtele.MAC, error) {
	var ip netip.Addr
	var mac swtele.MAC
	if f.ip != "" {
		a, err := netip.ParseAddr(f.ip)
		if err != nil {
			return ip, mac, invalid("无效的 IP 地址 %q", f.ip)
		}
		ip = a.Unmap()
	}
	if f.mac != "" {
		m, err := swtele.ParseMAC(f.mac)
		if err != nil || m.IsZero() || m.Multicast() {
			return ip, mac, invalid("无效的单播 MAC 地址 %q", f.mac)
		}
		mac = m
	}
	return ip, mac, nil
}

func (a *app) evpnCmd() *cobra.Command {
	var f evpnFilter
	var o outFlags
	cmd := &cobra.Command{Use: "evpn", Short: "查询 Fabric 设备的 EVPN MAC/IP 与转发表证据", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if f.when != "" && a.batch != "" {
			return invalid("--batch 与 --at 不能同时使用")
		}
		if cmd.Flags().Changed("vni") && (f.vni < 1 || f.vni > 16777215) {
			return invalid("VNI 必须在 1 到 16777215 之间")
		}
		for _, name := range []string{"ip", "mac", "vrf", "fabric", "at"} {
			if cmd.Flags().Changed(name) && strings.TrimSpace(cmd.Flag(name).Value.String()) == "" {
				return invalid("--%s 的值不能为空", name)
			}
		}
		ip, mac, err := f.addresses()
		if err != nil {
			return err
		}
		r, err := a.resources(cmd.Context(), true, true)
		if err != nil {
			return err
		}
		at, err := queryTime(f.when, r.Location)
		if err != nil {
			return err
		}
		batch, err := a.externalBatch(cmd.Context(), r, at)
		if err != nil {
			return err
		}
		sc := overlay.Scope{Origin: f.origin, VRF: f.vrf, VNI: f.vni}
		rows, err := r.EVPNBindings(cmd.Context(), batch, sc, ip, mac)
		if err != nil {
			return err
		}
		note := "批次 " + dash(batch) + "，采样时间按 " + r.Location.String() + " 显示"
		if len(rows) == 0 && !a.json && a.outputFormat(o.format) == "table" {
			hint, err := fabricSourceNote(cmd.Context(), r, batch)
			if err != nil {
				return err
			}
			note += "。" + hint
		}
		return emitRows(a, &o, "EVPN 表项", evpnTable(rows, clock{r.Location}), rows, note)
	}}
	cmd.Flags().StringVar(&f.origin, "fabric", "", "Fabric 名称")
	cmd.Flags().StringVar(&f.vrf, "vrf", "", "VRF")
	cmd.Flags().StringVar(&f.ip, "ip", "", "IP 地址")
	cmd.Flags().StringVar(&f.mac, "mac", "", "MAC 地址")
	cmd.Flags().IntVar(&f.vni, "vni", 0, "VNI")
	cmd.Flags().StringVar(&f.when, "at", "", "截止时间")
	o.add(cmd, 100)
	return cmd
}

func fabricSourceNote(ctx context.Context, r *bootstrap.Resources, batch string) (string, error) {
	if batch == "" {
		return "没有符合时间条件的已索引批次", nil
	}
	ok, err := r.HasFabric(ctx, batch)
	if err != nil {
		return "", err
	}
	if !ok {
		return "该批次没有冻结的 Fabric 观测，请检查 observation_sources", nil
	}
	return "该批次已保存 Fabric 观测，查询条件未匹配到表项", nil
}

func ipTextAddr(a netip.Addr) string {
	if !a.IsValid() {
		return "-"
	}
	return a.String()
}

var macKindText = map[swtele.MACKind]string{
	swtele.MACDynamic: "动态学习", swtele.MACStatic: "静态", swtele.MACAuth: "认证", swtele.MACBlocked: "阻断",
	swtele.MACRemote: "远端", swtele.MACSystem: "设备本机", swtele.MACOther: "其他",
}

func appendAddress(t *report.Table, clk clock, kind, vrf string, vlan int, addr netip.Addr, hw swtele.MAC, row history.AddressEvidence) bool {
	when := clk.time(row.ObservedAt)
	device := cmp.Or(row.Name, row.Mgmt)
	if device != row.Mgmt {
		device += "（" + row.Mgmt + "）"
	}
	switch {
	case kind == "arp" && row.ARP != nil:
		p := row.ARP
		if vrf != "" && vrf != p.VRF || vlan != 0 && vlan != p.VLAN || !hw.IsZero() && p.MAC != hw || addr.IsValid() && p.IP.Unmap() != addr {
			return false
		}
		hwText := p.MAC.String()
		if p.Incomplete || p.MAC.IsZero() {
			hwText = "未解析"
		}
		t.Add(row.Batch, device, when, coverageText[row.Coverage], p.IP.String(), hwText, dash(p.Interface), vlanNum(p.VLAN), dash(p.VRF), dash(p.Kind))
	case kind == "fdb" && row.FDB != nil:
		p := row.FDB
		if vlan != 0 && vlan != p.VLAN || !hw.IsZero() && p.MAC != hw {
			return false
		}
		next := p.Port
		if p.Remote.IsValid() {
			next = strings.TrimSpace(next + " 远端 VTEP " + p.Remote.String())
		}
		t.Add(row.Batch, device, when, coverageText[row.Coverage], "-", p.MAC.String(), dash(next), vlanNum(p.VLAN), "-", dash(cmp.Or(macKindText[p.Kind], string(p.Kind))))
	default:
		return false
	}
	return true
}

func evpnTable(rows []overlay.Binding, clk clock) *report.Table {
	t := &report.Table{Columns: []string{"Fabric", "设备", "VNI", "VRF", "IP", "MAC", "端口/远端VTEP", "来源", "时间"}}
	for _, b := range rows {
		next := b.Port
		if b.Remote.IsValid() {
			next = cmp.Or(next, b.Remote.String())
		}
		t.Add(b.Origin, b.Device.String(), fmt.Sprint(b.VNI), b.VRF, ipTextAddr(b.IP), b.MAC, next, b.Producer, clk.time(b.At))
	}
	return t
}

// A single-batch query must distinguish expired evidence from an empty device table.
func factBatches(ctx context.Context, archive bootstrap.ArchiveReader, batch string, from, to time.Time) ([]history.Batch, error) {
	if !from.IsZero() || !to.IsZero() {
		if batch != "" {
			return nil, invalid("--batch 与 --from/--to 不能组合")
		}
		return archive.Batches(ctx, from, to)
	}
	b, ok, err := archive.SelectBatch(ctx, batch, time.Time{})
	if err != nil {
		return nil, err
	}
	if !ok {
		if batch != "" {
			return nil, invalid("未知批次 %s", batch)
		}
		return []history.Batch{}, nil
	}
	if !b.Detail {
		return nil, &prunedBatchError{batch: b.Batch}
	}
	return []history.Batch{b}, nil
}

func addressRows(ctx context.Context, r *bootstrap.Resources, batches []history.Batch, kind, device, vrf string, vlan int, addr netip.Addr, hw swtele.MAC) (*report.Table, []history.AddressEvidence, []history.TableEvidence, error) {
	t := &report.Table{Columns: []string{"批次", "设备", "采样时间", "覆盖", "IP", "MAC", "端口", "VLAN", "VRF", "类型"}}
	rows := []history.AddressEvidence{}
	var tables []history.TableEvidence
	for _, b := range batches {
		if !b.Detail {
			continue
		}
		var found []history.AddressEvidence
		var err error
		if device == "" {
			found, err = r.Archive().Lookup(ctx, b.Batch, addr, hw)
		} else {
			dim := swtele.DimARP
			if kind == "fdb" {
				dim = swtele.DimMAC
			}
			var meta history.TableEvidence
			meta, found, err = r.Archive().DeviceTable(ctx, b.Batch, device, dim, addr, hw)
			if err == nil {
				tables = append(tables, meta)
			}
			if len(batches) > 1 && errors.Is(err, ledger.ErrNoDevice) {
				continue
			}
		}
		if err != nil {
			return nil, nil, nil, err
		}
		for _, row := range found {
			if !appendAddress(t, clock{r.Location}, kind, vrf, vlan, addr, hw, row) {
				continue
			}
			rows = append(rows, row)
		}
	}
	return t, rows, tables, nil
}

func (a *app) registerArchive(root *cobra.Command) {
	for _, group := range root.Commands() {
		switch group.Name() {
		case "ledger":
			group.AddCommand(a.archivedFactsCmd("arp"), a.archivedFactsCmd("fdb"), a.evpnCmd(), a.historicalAnalysisCmd(false), a.backfillCmd(), a.pruneCmd())
		case "risk":
			group.AddCommand(a.historicalAnalysisCmd(true))
		}
	}
}

func validateChangeKinds(kinds []string) error {
	for _, k := range kinds {
		if archiveChangeName(delta.Kind(k)) == "" {
			return invalid("未知变化类型 %q", k)
		}
	}
	return nil
}

func archiveChangeName(kind delta.Kind) string {
	switch string(kind) {
	case "device_added":
		return "新增设备"
	case "device_removed":
		return "移除设备"
	default:
		return changeText[kind]
	}
}

func emitArchiveRisks(a *app, o *outFlags, rows []history.Risk) error {
	t := &report.Table{Columns: []string{"批次", "采集设备", "本轮范围", "发现数", "策略来源", "策略摘要"}}
	for _, row := range rows {
		count := "—"
		if row.Scope == "observed" || row.Scope == "replayed" {
			count = fmt.Sprint(len(row.Assessment.Findings))
		}
		t.Add(row.Batch, row.Mgmt, chineseScope(row.Scope), count, chinesePolicy(row.PolicySource), row.Policy[:min(12, len(row.Policy))])
	}
	return emitRows(a, o, "风险评估历史", t, rows)
}

func emitArchiveGaps(a *app, o *outFlags, rows []history.ComparisonGap, kinds []string) error {
	rows = slices.DeleteFunc(rows, func(row history.ComparisonGap) bool {
		return a.batch != "" && row.Batch != a.batch || len(kinds) > 0 && !slices.ContainsFunc(kinds, func(kind string) bool {
			return row.Gap.Affects(delta.Kind(kind))
		})
	})
	t := &report.Table{Columns: []string{"基线", "批次", "缺测批次", "设备", "维度", "类别", "对象", "原因"}}
	for _, row := range rows {
		g := row.Gap
		t.Add(row.Previous, row.Batch, g.Batch, g.Mgmt, string(g.Dimension), cmp.Or(archiveChangeName(g.Kind), string(g.Kind)), dash(g.Key), gapText(g.Reason))
	}
	return emitRows(a, o, "不可比较的历史观测", t, rows)
}
