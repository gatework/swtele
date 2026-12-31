package cli

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/report"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/topology"
)

// portFilters are the scenario filters of the port and errors commands.
type portFilters struct {
	port, status, idle, flapping, speedBelow, mode, role, desc string
	vlan, macsAbove                                            int
	utilAbove, rateAbove                                       float64
	errors, growing, halfDuplex, noDesc, descMismatch, drift   bool
	kind                                                       string
}

func (f *portFilters) add(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.port, "port", "", flagPort)
	fl.StringVar(&f.status, "status", "", flagStatus)
	fl.StringVar(&f.idle, "idle", "", flagIdle)
	fl.StringVar(&f.flapping, "flapping", "", flagFlapping)
	fl.StringVar(&f.speedBelow, "speed-below", "", flagSpeedBelow)
	fl.StringVar(&f.mode, "mode", "", flagMode)
	fl.StringVar(&f.role, "role", "", flagRole)
	fl.StringVar(&f.desc, "desc", "", flagDesc)
	fl.IntVar(&f.vlan, "vlan", 0, flagVLAN)
	fl.IntVar(&f.macsAbove, "macs-above", 0, flagMACsAbove)
	fl.Float64Var(&f.utilAbove, "util-above", 0, flagUtilAbove)
	fl.Float64Var(&f.rateAbove, "rate-above", 0, flagRateAbove)
	fl.BoolVar(&f.errors, "errors", false, flagErrors)
	fl.BoolVar(&f.growing, "growing", false, flagGrowing)
	fl.BoolVar(&f.halfDuplex, "half-duplex", false, flagHalfDuplex)
	fl.BoolVar(&f.noDesc, "no-desc", false, flagNoDesc)
	fl.BoolVar(&f.descMismatch, "desc-mismatch", false, flagDescMismatch)
	fl.BoolVar(&f.drift, "drift", false, flagDrift)
	fl.StringVar(&f.kind, "kind", "", flagKind)
}

// portStateText distinguishes observed operating modes from a missing state.
func portStateText(i *swtele.Interface) string {
	if i.Admin == swtele.StateDown {
		return stateText(i)
	}
	switch i.Oper {
	case swtele.StateStandby:
		return "备用"
	case swtele.StateTesting:
		return "测试中"
	case swtele.StateMonitoring:
		return "镜像监控"
	case swtele.StateUp, swtele.StateDown:
		return stateText(i)
	case swtele.StateUnknown:
		return "未知"
	}
	return string(i.Oper)
}

func (f *portFilters) validate() error {
	for _, opt := range []struct {
		value, key string
		allowed    []string
	}{
		{f.kind, "kind", []string{"crc", "giants", "runts", "discards", "pause"}},
		{f.mode, "mode", []string{"access", "trunk", "hybrid", "routed"}},
		{f.role, "role", []string{"edge", "infra", "stack", "unused", "unknown"}},
	} {
		if opt.value != "" && !slices.Contains(opt.allowed, opt.value) {
			return invalid("无效的 --%s %q（可选 %s）", opt.key, opt.value, strings.Join(opt.allowed, "、"))
		}
	}
	return nil
}

// predicate builds the conjunction of the given filters.
func (f *portFilters) predicate(cmd *cobra.Command) (query.Port, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	var ps []query.Port
	if f.port != "" {
		k := swtele.InterfaceKey(f.port)
		ps = append(ps, func(r query.PortRow) bool { return r.Port.Key() == k })
	}
	if f.status != "" {
		if !slices.Contains(strings.Split(portStatuses, "、"), f.status) {
			return nil, invalid("无效的状态 %q（可选 %s）", f.status, portStatuses)
		}
		ps = append(ps, query.Status(f.status))
	}
	if f.idle != "" {
		d, err := parseAge(f.idle)
		if err != nil {
			return nil, err
		}
		ps = append(ps, query.Idle(d))
	}
	if f.flapping != "" {
		d, err := parseAge(f.flapping)
		if err != nil {
			return nil, err
		}
		ps = append(ps, query.Flapping(d))
	}
	if f.speedBelow != "" {
		bps, err := parseSpeed(f.speedBelow)
		if err != nil {
			return nil, err
		}
		ps = append(ps, query.SpeedBelow(bps))
	}
	add := func(on bool, p query.Port) {
		if on {
			ps = append(ps, p)
		}
	}
	add(f.mode != "", query.Mode(f.mode))
	add(f.role != "", query.Role(f.role))
	add(f.desc != "", query.Desc(f.desc))
	add(f.vlan > 0, query.VLAN(f.vlan))
	add(cmd.Flags().Changed("macs-above"), query.MACsAbove(f.macsAbove))
	add(cmd.Flags().Changed("util-above"), query.UtilAbove(f.utilAbove))
	add(cmd.Flags().Changed("rate-above"), query.RateAbove(f.rateAbove))
	add(f.errors, query.Errors())
	add(f.growing, func(r query.PortRow) bool { n, ok := query.KindGrowth(r, f.kind); return ok && n > 0 })
	add(f.halfDuplex, query.HalfDuplex())
	add(f.noDesc, query.NoDesc())
	add(f.descMismatch, query.DescMismatch())
	add(f.drift, query.Drifted())
	add(f.kind != "", query.Kind(f.kind))
	return query.All(ps...), nil
}

func (s *session) ports() []query.PortRow {
	q := s.q
	q.MaxSkew = s.v.Manifest.ObservationSkew
	if !s.runtime {
		round := s.v.Manifest.Round()
		q.Round = &round
	}
	return q.Ports(s.devs)
}

func (a *app) portCmd() *cobra.Command {
	var f portFilters
	var o outFlags
	var detail bool
	cmd := &cobra.Command{
		Use: "port [设备 端口 | 选择器...]", Aliases: []string{"端口"}, Short: shortPort,
		Example: "  swtele port SW01                       # 一台设备的端口台账\n" +
			"  swtele port SW01 GE1/0/1               # 查看端口结论和维护核查入口\n" +
			"  swtele port SW01 GE1/0/1 --detail      # 展开单个端口详情\n" +
			"  swtele port role=access --idle 30d     # 列出回收候选及待核实项\n" +
			"  swtele port --role edge --macs-above 5 # 疑似私接交换机的接入口\n" +
			"  swtele port --no-desc                  # up 但缺描述的端口",
		RunE: func(cmd *cobra.Command, args []string) error {
			selectors, exact, err := f.portArgs(cmd, args)
			if err != nil {
				return err
			}
			if detail && f.port == "" {
				return invalid("--detail 需要指定一个端口，例如 port SW01 GE1/0/1 --detail")
			}
			pred, err := f.predicate(cmd)
			if err != nil {
				return err
			}
			if exact && a.refresh[cmd].needsTargets() {
				selectors, err = a.singlePortTarget(cmd, selectors)
				if err != nil {
					return err
				}
			}
			s, err := a.portTopologySession(cmd, selectors, f.growing || f.port != "", 1)
			if err != nil {
				return err
			}
			if exact {
				if len(s.devs) > 1 && !s.runtime && s.v.Ledger.Batch != "" && (a.human(&o) || a.outputFormat(o.format) == "json") {
					return a.portChoices(cmd, s, &o, f.port, detail)
				}
				if err := s.validateExactPort(f.port); err != nil {
					return err
				}
			}
			return a.listPorts(cmd, s, &o, f, pred, exact && !detail)
		},
	}
	f.add(cmd)
	cmd.Flags().BoolVar(&detail, "detail", false, "展开单个端口的流量、错包、配置和风险证据")
	o.add(cmd, 200)
	return cmd
}

func (s *session) validateExactPort(name string) error {
	if len(s.devs) != 1 {
		return invalid("当前范围匹配 %d 台设备，请改用唯一的管理 IP", len(s.devs))
	}
	i := s.devs[0].Interfaces.Get(name)
	if i == nil {
		return invalid("该设备未观测到端口 %s，请核对端口名和接口采集记录", name)
	}
	if i.Kind != swtele.KindPhysical && i.Kind != swtele.KindAggregate && i.Kind != swtele.KindMgmt {
		return invalid("端口查询支持物理口、聚合口和管理口，请核对 %s 的接口类型", name)
	}
	return nil
}

func (a *app) listPorts(cmd *cobra.Command, s *session, o *outFlags, f portFilters, pred query.Port, brief bool) error {
	a.requirePreviousSample(f.growing && s.v.Prev == nil)
	all := s.ports()
	rows := query.Filter(all, pred)
	if f.port != "" && len(rows) == 1 && a.human(o) && o.sort == "" && !o.paged() {
		r := rows[0]
		if brief {
			a.printPortSummary(s, r)
		} else if err := a.printPort(cmd, s, r); err != nil {
			return err
		}
		if f.idle != "" {
			fmt.Fprintln(a.out(), "回收候选，待核实", idleReviewText(query.IdleGaps(r)))
		}
		return a.maintenanceFollowUp(cmd, s, r.Device, r.Port)
	}
	if f.idle != "" {
		return a.idlePorts(o, s, rows, len(all))
	}
	t := &report.Table{Columns: []string{"设备", "端口", "状态", "速率", "模式", "VLAN", "描述", "聚合", "角色", "邻居", "终端", "CRC"}}
	for _, r := range rows {
		i := r.Port
		mode := "-"
		if i.Switching != nil {
			mode = dash(modeText[i.Switching.Mode])
		}
		t.Add(r.Device.Name(), i.Name, portStateText(i), speed(i.Speed), mode, vlanText(i), dash(i.Desc), dash(i.Aggregate),
			dash(roleText[r.Role]), peerText(r.Peer, r.HasPeer), strconv.Itoa(r.MACs), count(i.Counters.CRC))
	}
	err := emitProjected(a, o, "端口台账", t, rows, s.portProjection(), matched(len(rows), len(all), "个端口"), s.dataNote())
	if f.port != "" {
		return err
	}
	return a.followUp(cmd, s, err)
}

// Positional shorthand is an exact identity lookup. Never pass an interface
// name to the selector parser, which would OR it with the device expression.
func (f *portFilters) portArgs(cmd *cobra.Command, args []string) ([]string, bool, error) {
	if len(args) != 2 || !swtele.ValidPortName(args[1]) {
		if len(args) == 2 && strings.Contains(args[1], "/") && !strings.Contains(args[1], "=") {
			if _, err := netip.ParsePrefix(args[1]); err != nil {
				return nil, false, invalid("请指定准确的接口名，例如 GE1/0/1")
			}
		}
		return args, false, nil
	}
	if cmd.Flags().Changed("port") {
		return nil, false, invalid("位置参数和 --port 不能同时指定端口")
	}
	host := strings.TrimSpace(args[0])
	if host == "" || strings.ContainsAny(host, "*?[]=, /\t\r\n") {
		return nil, false, invalid("单口查询请指定唯一设备名、ID 或管理 IP，按选择器筛选请用 --port")
	}
	f.port = args[1]
	if ip, err := netip.ParseAddr(host); err == nil {
		return []string{"ip=" + ip.Unmap().String()}, true, nil
	}
	return []string{"hostname=" + host, "id=" + host}, true, nil
}

// Resolve before any live operation. Freeze the one selected management
// address so a stored hostname alias cannot expand the dial list.
func (a *app) singlePortTarget(cmd *cobra.Command, selectors []string) ([]string, error) {
	sel, err := selectDevices(cmd, selectors)
	if err != nil {
		return nil, err
	}
	r, err := a.queryResources(cmd.Context(), a.refresh[cmd])
	if err != nil {
		return nil, err
	}
	if r.Inventory == nil {
		return nil, invalid("单口在线查询需要设备清单")
	}
	ids := sel.inventory(r.Inventory)
	if len(ids) != 1 {
		return nil, invalid("清单匹配 %d 台设备，请改用唯一的管理 IP", len(ids))
	}
	return []string{"ip=" + ids[0].Mgmt.String()}, nil
}

func (a *app) printPortSummary(s *session, r query.PortRow) {
	d, i := r.Device, r.Port
	line := func(format string, args ...any) { fmt.Fprintln(a.out(), term.SingleLine(fmt.Sprintf(format, args...))) }
	role := roleText[r.Role]
	if r.Role == topology.RoleUnused {
		role = "用途待核实"
	}
	line("%s %s　%s，%s，速率 %s", d.Name(), i.Name, portStateText(i), role, speed(i.Speed))
	if i.Desc != "" {
		line("描述 %s", i.Desc)
	}
	logical := i
	group := i.Aggregate
	if group != "" {
		logical = d.Interfaces.Get(group)
	} else if i.Kind == swtele.KindAggregate {
		group = i.Name
	}
	if group != "" {
		active := "选中状态待核实"
		if !s.runtime {
			if b := s.v.MaintenanceBundle(d, group, i.Name); b.ActiveBefore != nil {
				active = fmt.Sprintf("已核实 %d 个活动成员", *b.ActiveBefore)
				if b.ActiveAfter != nil && *b.ActiveAfter == 0 {
					active += "，移除后无活动成员"
				} else if slices.Contains(b.Risks, "min_links") {
					active += "，移除后低于最小活动成员数"
				}
			}
		}
		line("聚合 %s　%s", group, active)
	}
	if logical != nil && logical.Switching != nil {
		line("模式 %s，PVID %s，VLAN %s", dash(modeText[logical.Switching.Mode]), dash(optInt(logical.Switching.PVID)), vlanText(logical))
	}
	peer := peerText(r.Peer, r.HasPeer)
	if r.Peer.Ambiguous {
		peer = "多个邻居，待核实"
	} else if !r.HasPeer {
		peer = "未观测到邻居"
	}
	macs := "MAC 数待核实"
	if s.runtime && d.Coverage.Complete(swtele.DimMAC) || !s.runtime && s.v.Measurements().Ref(d, i.Name, swtele.DimMAC).Gap == "" {
		macs = fmt.Sprintf("学习到 %d 个 MAC", r.MACs)
	}
	line("邻居 %s，%s", peer, macs)
	if diff := query.Drift(r); len(diff) > 0 {
		line("配置和运行态不一致　%s", strings.Join(driftText(diff), "、"))
	}
	if growth, ok := query.Growth(r); ok && growth > 0 {
		line("输入错误较上一批次增长 %d", growth)
	}
	line("%s", s.dataNote())
}

func (a *app) idlePorts(o *outFlags, s *session, rows []query.PortRow, total int) error {
	t := &report.Table{Columns: []string{"设备", "端口", "状态", "断开记录", "描述", "待核实"}}
	for _, r := range rows {
		duration, never, _ := query.DownFor(r)
		when := since(duration)
		if never {
			when = "设备未记录链路变化"
		}
		t.Add(r.Device.Name(), r.Port.Name, portStateText(r.Port), when, dash(r.Port.Desc), idleReviewText(query.IdleGaps(r)))
	}
	project := s.portProjection()
	return emitProjected(a, o, "端口回收候选", t, rows, func(r query.PortRow) observedPort {
		p := project(r)
		duration, never, _ := query.DownFor(r)
		p.Idle = &idleCandidate{ReviewRequired: true, DownSeconds: int64(duration.Seconds()), Never: never, Gaps: query.IdleGaps(r)}
		return p
	}, matched(len(rows), total, "个端口"), "仅列回收候选，请先核对业务预留和接线", s.dataNote())
}

// printPort is the detail view of one port.
func (a *app) printPort(cmd *cobra.Command, s *session, r query.PortRow) error {
	w, d, i := a.out(), r.Device, r.Port
	fmt.Fprintf(w, "%s %s：%s，速率 %s %s，MTU %s\n", d.Name(), i.Name, portStateText(i), speed(i.Speed), dash(duplexText[i.Duplex]), dash(optInt(i.MTU)))
	fmt.Fprintf(w, "描述：%s\n", dash(i.Desc))
	fmt.Fprintf(w, "类型：%s，介质 %s，MAC %s，拓扑角色 %s", dash(kindText[i.Kind]), dash(i.Media), dash(i.MAC.String()), dash(roleText[r.Role]))
	if i.Aggregate != "" {
		fmt.Fprintf(w, "，属于聚合 %s", i.Aggregate)
	}
	fmt.Fprintln(w)
	if sw := i.Switching; sw != nil {
		fmt.Fprintf(w, "二层：%s，PVID %s，VLAN %s\n", dash(modeText[sw.Mode]), dash(optInt(sw.PVID)), vlanText(i))
	}
	for _, ad := range i.Addresses {
		fmt.Fprintf(w, "地址：%s %s\n", ad.Prefix, dash(i.VRF))
	}
	if r.Config != nil {
		c := r.Config.Intent()
		cfg := fmt.Sprintf("配置意图：模式 %s", dash(modeText[c.Mode]))
		if c.PVID > 0 {
			cfg += "，PVID " + strconv.Itoa(c.PVID)
		}
		if c.Allowed != "" {
			cfg += "，VLAN " + c.Allowed
		}
		if c.Aggregate != "" && c.Aggregate != "none" {
			cfg += "，聚合 " + c.Aggregate
		}
		if c.Admin == swtele.StateDown {
			cfg += "，shutdown"
		}
		fmt.Fprintln(w, cfg)
		if diff := query.Drift(r); len(diff) > 0 {
			fmt.Fprintf(w, "  与运行态不一致：%s\n", strings.Join(driftText(diff), "、"))
		}
	}
	printCounters(a, r)
	switch {
	case i.Flap.Never:
		fmt.Fprintln(w, "抖动：从未 up/down")
	case i.Flap.Since.OK:
		fmt.Fprintf(w, "最近一次 up/down：%s\n", since(i.Flap.Since.V))
	}
	if x := i.Optics; x != nil && x.Present {
		printOptic(a, query.OpticRow{Device: d, Port: i, Optic: x})
	}
	fmt.Fprintf(w, "邻居：%s\n", peerText(r.Peer, r.HasPeer))
	printEndpoints(a, s, d, i)
	if err := a.printPortRisks(cmd, s, d, i); err != nil {
		return err
	}
	fmt.Fprintln(w, s.dataNote())
	return nil
}

func printCounters(a *app, r query.PortRow) {
	w, c := a.out(), r.Port.Counters
	fmt.Fprintf(w, "流量：入 %s 包 / 出 %s 包", count(c.In.Packets), count(c.Out.Packets))
	if rt := r.Port.Rates; rt.InBps.OK || rt.OutBps.OK {
		fmt.Fprintf(w, "，%s平均", window(rt.Window))
		if rt.InBps.OK {
			fmt.Fprintf(w, " 入 %.1f Mb/s", rt.InBps.V/1e6)
		}
		if rt.OutBps.OK {
			fmt.Fprintf(w, " 出 %.1f Mb/s", rt.OutBps.V/1e6)
		}
	}
	if load := r.Port.Utilization(nil).Peak(); load.OK {
		fmt.Fprintf(w, "（利用率 %s）", percent(load.V))
	}
	fmt.Fprintln(w)
	line := fmt.Sprintf("错包：CRC %s，输入错误 %s，giants %s，runts %s，出向丢弃 %s", count(c.CRC), count(c.In.Errors), count(c.Giants), count(c.Runts), count(c.Out.Discards))
	if rate := c.InboundErrorRate(); rate.OK {
		line += "，错误率 " + rateText(rate)
	}
	if g, ok := query.Growth(r); ok {
		line += fmt.Sprintf("，较上一批次增长 %d", g)
	}
	fmt.Fprintln(w, line)
}

func printEndpoints(a *app, s *session, d *swtele.Device, i *swtele.Interface) {
	w := a.out()
	macs := s.v.Ledger.EntriesOn(d, i.Name)
	if len(macs) == 0 {
		return
	}
	fmt.Fprintf(w, "口下终端：%d 个 MAC\n", len(macs))
	for n, e := range macs {
		if n == 10 {
			fmt.Fprintf(w, "  ……另有 %d 个，见 swtele endpoints %s --port %s\n", len(macs)-10, d.Identity.Mgmt, i.Name)
			break
		}
		ips := s.attachedIPs(d, e)
		fmt.Fprintf(w, "  %s VLAN %d %s\n", e.MAC, e.VLAN, strings.Join(ips, "、"))
	}
}

// A learning port can carry transit traffic. Display an IP only when the
// scoped MAC and the individual IP agree on this attachment and sample window.
func (s *session) attachedIPs(d *swtele.Device, e swtele.MACEntry) []string {
	opts := s.v.LocationOptions()
	opts.Site, opts.VLAN = d.Identity.Site, e.VLAN
	location := s.v.Locate(e.MAC.String(), opts)
	port, ok := location.Attachment()
	if !ok || port.Mgmt != d.Identity.Mgmt.String() || swtele.InterfaceKey(port.Interface) != swtele.InterfaceKey(e.Port) {
		return nil
	}
	ips := make([]string, 0, len(location.Bindings))
	for _, b := range location.Bindings {
		if !b.IP.IsValid() || slices.Contains(ips, b.IP.String()) {
			continue
		}
		l := s.v.Locate(b.IP.String(), opts)
		p, ok := l.Attachment()
		if ok && l.MAC == e.MAC && p.Mgmt == port.Mgmt && p.Interface == port.Interface && p.VLAN == e.VLAN {
			ips = append(ips, b.IP.String())
		}
	}
	return ips
}

var driftNames = map[string]string{"mode": "端口模式", "pvid": "PVID", "vlans": "允许 VLAN", "admin": "管理状态", "aggregate": "聚合归属"}

func driftText(kinds []string) []string {
	out := make([]string, len(kinds))
	for n, k := range kinds {
		out[n] = cmp.Or(driftNames[k], k)
	}
	return out
}

func optInt(o swtele.Opt[int]) string {
	if !o.OK {
		return ""
	}
	return strconv.Itoa(o.V)
}

// errorsCmd lists ports with inbound errors, worst rate first.
func (a *app) errorsCmd() *cobra.Command {
	var f portFilters
	var o outFlags
	cmd := &cobra.Command{
		Use: "errors [选择器...]", Aliases: []string{"错包"}, Short: shortErrors,
		Example: "  swtele errors                       # 全网有错包的端口，按错误率排序\n" +
			"  swtele errors --growing             # 较上一批次仍在增长\n" +
			"  swtele errors role=core --kind crc  # 核心设备的 CRC",
		RunE: func(cmd *cobra.Command, args []string) error {
			f.errors = f.kind == "" && !f.growing
			pred, err := f.predicate(cmd)
			if err != nil {
				return err
			}
			s, err := a.portTopologySession(cmd, args, true, 1)
			if err != nil {
				return err
			}
			a.requirePreviousSample(f.growing && s.v.Prev == nil)
			all := s.ports()
			rows := query.Filter(all, pred)
			// Up ports first: errors on a dead port are history; then the
			// growing ones, then the worst share of errored packets.
			slices.SortStableFunc(rows, func(x, y query.PortRow) int {
				gx, _ := query.KindGrowth(x, f.kind)
				gy, _ := query.KindGrowth(y, f.kind)
				return cmp.Or(cmp.Compare(boolRank(y.Port.Up()), boolRank(x.Port.Up())), cmp.Compare(gy, gx),
					cmp.Compare(y.Port.Counters.InboundErrorRate().Or(-1), x.Port.Counters.InboundErrorRate().Or(-1)))
			})
			if f.kind != "" {
				return a.errorFollowUp(cmd, s, rows, a.emitCounterKind(&o, s, rows, f.kind, len(all)))
			}

			t := &report.Table{Columns: []string{"设备", "端口", "状态", "CRC", "输入错误", "入包", "错误率", "较上批增长", "描述", "邻居"}}
			for _, r := range rows {
				i, grow := r.Port, "-"
				if g, ok := query.Growth(r); ok {
					grow = strconv.FormatUint(g, 10)
				}
				t.Add(r.Device.Name(), i.Name, portStateText(i), count(i.Counters.CRC), count(i.Counters.In.Errors), count(i.Counters.In.Packets),
					rateText(i.Counters.InboundErrorRate()), grow, dash(i.Desc), peerText(r.Peer, r.HasPeer))
			}
			notes := []string{matched(len(rows), len(all), "个端口"), s.dataNote()}
			if s.v.Prev == nil {
				notes = append(notes, "提示：没有上一批次，无法判断错包是否仍在增长")
			}
			return a.errorFollowUp(cmd, s, rows, emitProjected(a, &o, "错包端口", t, rows, s.portProjection(), notes...))
		},
	}
	f.add(cmd)
	o.add(cmd, 100)
	return cmd
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

var counterNames = map[string]string{"crc": "CRC", "giants": "超长帧", "runts": "短帧", "in_discards": "入向丢弃", "out_discards": "出向丢弃", "in_pause": "入向暂停帧", "out_pause": "出向暂停帧"}

func (a *app) emitCounterKind(o *outFlags, s *session, rows []query.PortRow, kind string, total int) error {
	t := &report.Table{Columns: []string{"设备", "端口", "状态"}}
	for _, name := range query.CounterNames(kind) {
		label := counterNames[name]
		t.Columns = append(t.Columns, label, label+"增长")
	}
	for _, r := range rows {
		cells := []string{r.Device.Name(), r.Port.Name, portStateText(r.Port)}
		for _, v := range query.ReadCounters(r, kind) {
			delta := count(v.Delta)
			if v.Reset {
				delta = "计数清零或重启"
			}
			cells = append(cells, count(v.Total), delta)
		}
		t.Add(cells...)
	}
	notes := []string{matched(len(rows), total, "个端口"), s.dataNote()}
	if s.v.Prev == nil {
		notes = append(notes, "提示：没有上一批次，无法判断计数是否仍在增长")
	}
	type entry struct {
		observedPort
		Counters []query.CounterReading `json:"counters"`
	}
	project := s.portProjection()
	return emitProjected(a, o, "端口计数", t, rows, func(r query.PortRow) entry {
		return entry{project(r), query.ReadCounters(r, kind)}
	}, notes...)
}

type portEnd struct {
	Device string     `json:"device"`
	Port   string     `json:"port"`
	Mgmt   netip.Addr `json:"mgmt,omitzero"`
}

func observedEnd(e topology.End) portEnd {
	p := portEnd{Device: e.Name, Port: e.Port}
	if e.Device != nil {
		p.Device = e.Device.Name()
		p.Mgmt = e.Device.Identity.Mgmt
	}
	return p
}

type idleCandidate struct {
	ReviewRequired bool     `json:"review_required"`
	DownSeconds    int64    `json:"down_seconds,omitempty"`
	Never          bool     `json:"never_flapped,omitempty"`
	Gaps           []string `json:"gaps,omitempty"`
}

type observedPort struct {
	portSummary
	Idle         *idleCandidate            `json:"idle,omitempty"`
	DeviceKey    string                    `json:"device_key"`
	Observations []workflow.ObservationRef `json:"observations,omitempty"`
}

// Keep a read tied to its original publication, even for an inherited port.
// Live results have no stable batch and deliberately omit observation links.
func (s *session) portProjection() func(query.PortRow) observedPort {
	var index *workflow.MeasurementIndex
	return func(r query.PortRow) observedPort {
		o := observedPort{portSummary: summarizePort(r), DeviceKey: swtele.ObservationKey(r.Device.Identity)}
		if s.runtime || s.v.Ledger.Batch == "" {
			return o
		}
		if index == nil {
			index = s.v.Measurements()
		}
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters} {
			o.Observations = append(o.Observations, index.Ref(r.Device, r.Port.Name, dim))
		}
		return o
	}
}

type portSummary struct {
	portEnd
	Oper      swtele.State       `json:"oper,omitempty"`
	Admin     swtele.State       `json:"admin,omitempty"`
	Speed     swtele.Opt[uint64] `json:"speed_bps"`
	Desc      string             `json:"description,omitempty"`
	Aggregate string             `json:"aggregate,omitempty"`
	Switching *swtele.Switchport `json:"switching,omitempty"`
	Role      topology.Role      `json:"role"`
	Peer      *portEnd           `json:"peer,omitempty"`
	MACs      int                `json:"macs"`
	CRC       swtele.Opt[uint64] `json:"crc"`
	Errors    swtele.Opt[uint64] `json:"input_errors"`
	Packets   swtele.Opt[uint64] `json:"input_packets"`
	Growth    swtele.Opt[uint64] `json:"error_growth"`
}

func summarizePort(r query.PortRow) portSummary {
	i := r.Port
	s := portSummary{
		portEnd: portEnd{r.Device.Name(), i.Name, r.Device.Identity.Mgmt},
		Oper:    i.Oper, Admin: i.Admin, Speed: i.Speed, Desc: i.Desc, Aggregate: i.Aggregate, Switching: i.Switching,
		Role: r.Role, MACs: r.MACs, CRC: i.Counters.CRC, Errors: i.Counters.In.Errors,
		Packets: i.Counters.In.Packets, Growth: observed(query.Growth(r)),
	}
	if r.HasPeer {
		p := observedEnd(r.Peer)
		s.Peer = &p
	}
	return s
}

func (a *app) errorFollowUp(cmd *cobra.Command, s *session, rows []query.PortRow, err error) error {
	if len(rows) == 1 {
		return a.portFollowUp(cmd, s, err, rows[0].Device.Identity.Mgmt.String(), rows[0].Port.Name)
	}
	return a.followUp(cmd, s, err)
}

func idleReviewText(gaps []string) string {
	labels := map[string]string{
		"interfaces": "接口状态", "flap": "链路变动", "neighbors": "邻居", "mac": "MAC 表", "aggregates": "聚合",
		"stp": "生成树", "config": "配置", "sample_window": "采样时间", "uptime": "开机时长", "port_mode": "端口模式", "description": "端口描述",
	}
	names := []string{"业务预留和接线"}
	for _, gap := range gaps {
		names = append(names, cmp.Or(labels[gap], gap))
	}
	return strings.Join(names, "、")
}
