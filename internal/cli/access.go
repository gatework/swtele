package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/overlay"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

type locationFilter struct {
	scope, site, fabric, vrf, at string
	vlan, vni                    int
}

func (f *locationFilter) mapFlags(c *cobra.Command) {
	fl := c.Flags()
	fl.StringVar(&f.scope, "scope", "", "网络范围 ID")
	fl.StringVar(&f.site, "site", "", "站点")
	fl.IntVar(&f.vlan, "vlan", 0, "本地 VLAN")
	fl.StringVar(&f.at, "at", "", "历史视图截止时间")
}

func (f *locationFilter) flags(c *cobra.Command) {
	f.mapFlags(c)
	fl := c.Flags()
	fl.StringVar(&f.fabric, "fabric", "", "具名 Fabric 来源")
	fl.StringVar(&f.vrf, "vrf", "", "路由域")
	fl.IntVar(&f.vni, "vni", 0, "VXLAN VNI")
}

// located keeps the established wired result and adds independently scoped evidence.
type located struct {
	locate.Location
	Level          string            `json:"level"`
	Boundaries     []catalog.Link    `json:"boundaries,omitempty"`
	Subnets        []catalog.Subnet  `json:"subnets,omitempty"`
	Networks       []catalog.Scope   `json:"networks,omitempty"`
	Downstream     []locate.Location `json:"downstream,omitempty"`
	ScopeAmbiguous bool              `json:"scope_ambiguous,omitempty"`
	Overlay        *overlay.Result   `json:"overlay,omitempty"`
}

type accessView struct {
	*session
	manual  catalog.Snapshot
	batch   string
	options locationFilter
}

func (a *app) accessView(cmd *cobra.Command, f locationFilter, targets ...string) (*accessView, error) {
	if f.vlan < 0 || f.vlan > 4094 || f.vni < 0 || f.vni > 16777215 {
		return nil, invalid("VLAN 或 VNI 超出范围")
	}
	var s *session
	var at time.Time
	var err error
	if f.at == "" {
		s, err = a.querySession(cmd, nil, false, targets)
	} else {
		spec := a.refresh[cmd]
		if a.batch != "" || spec != nil && (spec.live || spec.collect) {
			return nil, invalid("--at 与 --batch 或联机采集冲突")
		}
		r, readErr := a.openResources(cmd.Context(), bootstrap.Settings{Query: true, Pinned: true, ReadOnly: true})
		if readErr != nil {
			return nil, readErr
		}
		at, err = queryTime(f.at, r.Location)
		if err == nil {
			s, err = a.accessSession(cmd, r, at, targets)
		}
	}
	if err != nil {
		return nil, err
	}
	return a.bindAccessView(cmd.Context(), s, f, at)
}

func (a *app) bindAccessView(ctx context.Context, s *session, f locationFilter, at time.Time) (*accessView, error) {
	if at.IsZero() && a.batch != "" {
		at = s.v.Manifest.At
	}
	manual, err := s.r.Network(ctx, at)
	if err != nil {
		return nil, err
	}
	if f.scope != "" && !slices.ContainsFunc(manual.Scopes, func(s catalog.Scope) bool { return s.ID == f.scope }) {
		return nil, invalid("找不到网络范围 %q，请用 swtele network scope list 查看", f.scope)
	}
	var batch string
	if s.v.Manifest.ExternalDigest != "" || len(s.v.Manifest.ExternalSources) > 0 {
		batch = s.v.Manifest.Batch
	}
	return &accessView{s, manual, batch, f}, nil
}
func (a *app) accessSession(cmd *cobra.Command, r *bootstrap.Resources, at time.Time, targets []string) (*session, error) {
	view, err := r.Archive().PathView(cmd.Context(), "", at, targets, false)
	if err != nil {
		return nil, friendly(err)
	}
	sel, err := selectDevices(cmd, nil)
	if err != nil {
		return nil, err
	}
	sp := a.refresh[cmd]
	s := &session{r: r, clk: clock{loc: r.Location}, selected: !sel.flags.Empty() || !sel.positional.Empty()}
	s.setView(view)
	s.selectLedger(sel)
	if s.selected || cmd.Flags().Changed("exclude") {
		s.setView(view.ForDevices(s.devs, nil))
	}
	gaps := s.missingDevices(sel)
	if len(gaps) > 0 || selectedEvidenceIncomplete(s, sp) {
		a.readErr = errors.Join(a.readErr, errors.New("所选设备的历史证据不完整"))
	}
	if a.json {
		a.freshness = ledgerFreshness(s, s.devs, sp)
		a.freshness.Devices = append(a.freshness.Devices, gaps...)
	}
	return s, nil
}

func findExternal(ctx context.Context, r *bootstrap.Resources, m ledger.Manifest, target string, scope overlay.Scope, skew time.Duration) (overlay.Result, error) {
	if ip, err := netip.ParseAddr(target); err == nil {
		return r.FindObservation(ctx, m, ip, scope, skew)
	}
	if mac, err := swtele.ParseMAC(target); err == nil && !mac.IsZero() && !mac.Multicast() {
		return r.FindMACObservation(ctx, m, mac, scope, skew)
	}
	return overlay.Result{}, nil
}

func (v *accessView) resolve(ctx context.Context, q string) (located, error) {
	f := v.options
	addr, _ := netip.ParseAddr(q)
	answer := located{Location: locate.Location{Query: q, IP: addr.Unmap(), Confidence: locate.Unknown}, Level: "unknown"}
	answer.bindNetwork(v.manual, f)
	if f.scope != "" && len(answer.Networks) != 1 {
		return answer, nil
	}
	f, wired, readExternal := boundScope(f, answer)
	skew := v.v.Manifest.ObservationSkew
	if wired {
		opts := locate.Options{TrunkLimit: v.r.Config.TrunkLimit, MaxSkew: skew}
		opts.Site, opts.VRF, opts.VLAN = f.site, f.vrf, f.vlan
		answer.Location = v.v.Locate(q, opts)
	}
	if readExternal && v.batch != "" && (f.site == "" || f.fabric != "") {
		scope := overlay.Scope{Origin: f.fabric, VRF: f.vrf, VLAN: f.vlan, VNI: f.vni}
		match, err := findExternal(ctx, v.r, v.v.Manifest, q, scope, skew)
		if err != nil {
			return answer, err
		}
		overlay.AttachAPs(&match, v.v.Ledger, v.v.Graph, skew)
		if len(match.Matches) > 0 || f.fabric != "" {
			answer.Overlay = &match
			answer.Downstream = overlay.Downstream(match, v.v.Ledger, v.v.Graph, locate.Options{TrunkLimit: v.r.Config.TrunkLimit, MaxSkew: skew}, skew)
		}
	}
	answer.summarize(skew)
	return answer, nil
}

// bindNetwork selects a longest prefix independently inside every eligible routing scope.
func (l *located) bindNetwork(c catalog.Snapshot, f locationFilter) {
	matches := c.Match(l.IP, f.scope)
	nodes := map[string]bool{}
	matchedScopes := map[string]bool{}
	for _, s := range c.Scopes {
		if f.scope != "" && f.scope != s.ID || f.site != "" && f.site != s.Site || f.fabric != "" && f.fabric != s.Fabric || f.vrf != "" && f.vrf != s.VRF {
			continue
		}
		matched := false
		for _, n := range matches {
			if n.Scope != s.ID || f.vlan != 0 && n.VLAN != f.vlan || f.vni != 0 && n.VNI != f.vni {
				continue
			}
			matched = true
			matchedScopes[s.ID] = true
			l.Subnets = append(l.Subnets, n)
			if n.Node != "" {
				nodes[n.Node] = true
			}
		}
		if matched || s.ID == f.scope {
			l.Networks = append(l.Networks, s)
		}
	}
	l.Boundaries = networkBoundaries(c.Links, nodes, matchedScopes)
}

func networkBoundaries(links []catalog.Link, nodes, matchedScopes map[string]bool) []catalog.Link {
	var out []catalog.Link
	for _, link := range links {
		// The catalog accepts operator-supplied relation types. Only physical
		// and cable describe local wiring; preserve the declared type of a
		// routed boundary such as a VPN, private circuit or cloud interconnect.
		if strings.EqualFold(link.Kind, "physical") || strings.EqualFold(link.Kind, "cable") {
			continue
		}
		if link.ScopeConflict || link.Scope != "" && !matchedScopes[link.Scope] && !(link.CrossScope() && (nodes[link.From] || nodes[link.To])) {
			continue
		}
		if nodes[link.From] || nodes[link.To] || matchedScopes[link.Scope] {
			out = append(out, link)
		}
	}
	return out
}

func (l *located) summarize(skew time.Duration) {
	level, conflict := overlay.AttachmentLevel(&l.Location, l.Overlay, l.Downstream, skew)
	l.ScopeAmbiguous = len(l.Networks) > 1 || len(l.Subnets) > 1 || conflict
	switch {
	case l.ScopeAmbiguous:
		l.Level = string(locate.Ambiguous)
	case level == string(locate.Unknown) && len(l.Subnets) > 0:
		l.Level = "subnet"
	default:
		l.Level = level
	}
}

func (l *located) conclusion() string {
	switch l.Level {
	case string(locate.Exact):
		return "定位至唯一交换机接入口"
	case "subnet":
		return "匹配登记网段"
	case "wireless_ap":
		return "关联至无线 AP"
	case "ap_uplink":
		return "定位至 AP 上联口，终端无线关联待核实"
	case "ap_device":
		return "地址属于接入 AP"
	case "vpc_candidate":
		return "已定位两个学习口，配置指向 vPC 双归"
	case "vpc":
		return "已确认 vPC 双归接入"
	case "leaf_port":
		return "定位至 Leaf 转发口"
	case "vtep":
		return "定位至远端 VTEP"
	case "binding":
		return "已观测地址绑定"
	}
	return confidenceText[locate.Confidence(l.Level)]
}

func boundScope(f locationFilter, answer located) (locationFilter, bool, bool) {
	wired := f.fabric == "" && f.vni == 0
	readExternal := true
	if f.scope != "" {
		d := answer.Networks[0]
		if f.site != "" && f.site != d.Site || f.vrf != "" && f.vrf != d.VRF || f.fabric != "" && f.fabric != d.Fabric {
			return f, false, false
		}
		f.site, f.vrf, f.fabric = d.Site, d.VRF, d.Fabric
		wired = wired && (d.Site != "" || d.VRF != "") && d.Fabric == ""
		readExternal = d.Fabric != ""
		if len(answer.Subnets) == 1 {
			n := answer.Subnets[0]
			if f.vlan != 0 && n.VLAN != 0 && f.vlan != n.VLAN || f.vni != 0 && n.VNI != 0 && f.vni != n.VNI {
				return f, false, false
			}
			f.vlan, f.vni = cmp.Or(f.vlan, n.VLAN), cmp.Or(f.vni, n.VNI)
		}
	}
	return f, wired, readExternal
}

func (l *located) extraLines(s *session, why bool) []string {
	var out []string
	if v := l.VPC; v != nil {
		var dates []string
		for _, member := range v.Members {
			dates = append(dates, s.clk.time(member.ConfiguredAt))
		}
		detail := fmt.Sprintf("vPC 配置：域 %s，成员 %s，配置采样 %s", v.Domain, v.ID, strings.Join(distinctLines(dates), "、"))
		if l.Level != "vpc" {
			detail += "；本次双归运行状态待核实"
		}
		out = append(out, detail)
	}
	for _, s := range l.Subnets {
		out = append(out, fmt.Sprintf("网段归属 %s %s %s", s.Scope, s.CIDR, s.Name))
	}
	for _, b := range l.Boundaries {
		out = append(out, fmt.Sprintf("登记连接 %s — %s（%s，%s）", b.From, b.To, b.Kind, b.ID))
	}
	if l.Overlay != nil {
		var facts []string
		for _, m := range l.Overlay.Matches {
			if why {
				out = append(out, overlayLine(m)+"，采样 "+s.clk.time(m.At))
			} else {
				facts = append(facts, observationLines(s, m)...)
			}
		}
		out = append(out, distinctLines(facts)...)
	}
	for _, p := range l.Downstream {
		if a, ok := p.Attachment(); ok {
			out = append(out, "接入交换机 "+a.Mgmt+" "+a.Interface)
		}
	}
	if l.ScopeAmbiguous {
		out = append(out, "作用域或接入位置存在多个匹配，请核对来源、网络范围和采样时间")
	}
	return out
}

func observationLines(s *session, m overlay.Match) []string {
	if m.Kind == overlay.Wireless {
		fact := fmt.Sprintf("控制器 %s（%s）观测到 %s", m.Device, s.clk.time(m.At), m.MAC)
		if m.AP != "" {
			fact += "，AP " + m.AP
		}
		if m.SSID != "" {
			fact += "，SSID " + m.SSID
		}
		if !m.Status.Complete() {
			fact += "，会话表覆盖不完整"
		}
		lines := []string{fact}
		for _, p := range m.APPorts {
			lines = append(lines, "AP 上联交换机："+observationPort(s, p.Device, p.Port))
		}
		return lines
	}
	scope := "Fabric " + m.Origin
	if m.VRF != "" {
		scope += "，VRF " + m.VRF
	}
	if m.VNI != 0 {
		scope += fmt.Sprintf("，VNI %d", m.VNI)
	}
	var out []string
	for _, p := range m.Ports {
		out = append(out, fmt.Sprintf("%s，本地学习口 %s（%s）", scope, observationPort(s, p.Device, p.Port), s.clk.time(p.At)))
	}
	if m.Remote.IsValid() {
		out = append(out, scope+"，远端 VTEP "+m.Remote.String()+"（"+s.clk.time(m.At)+"）")
	}
	if len(out) == 0 {
		out = append(out, scope+"，观测到地址绑定（"+s.clk.time(m.At)+"）")
	}
	return out
}

func observationPort(s *session, host netip.Addr, port string) string {
	name := host.String()
	if d := s.v.Ledger.Device(name); d != nil && d.Name() != name {
		name = d.Name() + "（" + name + "）"
	}
	return name + " " + port
}

func overlayLine(m overlay.Match) string {
	var row strings.Builder
	fmt.Fprintf(&row, "%s %s：%s，设备 %s", m.Kind, m.Origin, m.MAC, m.Device)
	if m.AP != "" {
		row.WriteString("，AP " + m.AP)
	}
	if m.SSID != "" {
		row.WriteString("，SSID " + m.SSID)
	}
	if m.Remote.IsValid() {
		row.WriteString("，远端 VTEP " + m.Remote.String())
	}
	for _, p := range m.Ports {
		row.WriteString("，本地 " + p.Device.String() + " " + p.Port)
	}
	for _, p := range m.APPorts {
		row.WriteString("，AP 上联 " + p.Device.String() + " " + p.Port)
		if p.Power.Requested != "" {
			row.WriteString("，LLDP 申请功率 " + p.Power.Requested)
		}
		if p.Power.Allocated != "" {
			row.WriteString("，LLDP 分配功率 " + p.Power.Allocated)
		}
	}
	if len(m.Gaps) > 0 {
		row.WriteString("，" + strings.Join(m.Gaps, "、"))
	}
	return row.String()
}

func (a *app) accessCmd() *cobra.Command {
	var f locationFilter
	var to string
	var why bool
	var o outFlags
	cmd := &cobra.Command{Use: "access <IP|MAC>", Short: "沿有线或无线接入点查询到核心的物理链", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		v, err := a.accessView(cmd, f, args...)
		if err != nil {
			return err
		}
		answer, err := v.resolve(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		trees := v.paths(answer, to)
		t := v.accessTable(trees, why)
		data := struct {
			Endpoint located           `json:"endpoint"`
			Trees    []path.AccessTree `json:"paths"`
		}{answer, trees}
		notes := append([]string{"接入定位：" + endText(answer)}, answer.extraLines(v.session, why)...)
		for _, tree := range trees {
			if tree.Reason != "" {
				line := v.nodeName(tree.Start) + "：" + tree.Reason
				if len(tree.Targets) > 0 {
					var names []string
					for _, id := range tree.Targets[:min(5, len(tree.Targets))] {
						names = append(names, v.nodeName(id))
					}
					line += "（可选 " + strings.Join(names, "、") + "）"
				}
				notes = append(notes, line)
			}
		}
		if why {
			notes = append(notes, answer.Notes...)
		}
		if format := a.outputFormat(o.format); format == "" || format == "text" || format == "table" {
			for _, line := range notes {
				fmt.Fprintln(a.out(), line)
			}
			notes = nil
			if len(t.Rows) == 0 {
				return nil
			}
		}
		return a.emit(&o, "接入路径", t, data, notes...)
	}}
	cmd.Flags().StringVar(&to, "to", "", "指定目的节点，默认同站点核心")
	cmd.Flags().BoolVar(&why, "why", false, "显示定位证据")
	f.flags(cmd)
	o.add(cmd, 100)
	return cmd
}

func (v *accessView) nodeName(key string) string {
	if d := v.v.Ledger.Device(key); d != nil {
		return d.Name()
	}
	for _, n := range v.manual.Nodes {
		if n.ID == key && n.Name != "" {
			return n.Name
		}
	}
	return key
}
func (v *accessView) accessTable(trees []path.AccessTree, why bool) *report.Table {
	t := &report.Table{Columns: []string{"起点", "分支", "本端", "本端口", "对端", "对端口", "关系", "证据", "VLAN 承载"}}
	for _, tree := range trees {
		add := func(branch string, s path.Segment) {
			start := v.nodeName(tree.Start)
			switch tree.StartEvidence {
			case "manual_node":
				start += "（登记节点）"
			case "manual_gateway":
				start += "（登记网关，终端接入未知）"
			case "manual_subnet_node":
				start += "（登记网段节点，终端接入未知）"
			}
			if why && len(s.Members) > 0 {
				branch += "（" + strings.Join(s.Members, "、") + "）"
			}
			t.Add(start, branch, v.nodeName(s.From.Node), s.From.Port, v.nodeName(s.To.Node), s.To.Port, relationLabel(s.Kind), relationLabel(s.Evidence), relationLabel(s.Carriage))
		}
		for i, b := range tree.Branches {
			for _, s := range b {
				add(strconv.Itoa(i+1), s)
			}
		}
		for i, b := range tree.Partial {
			for _, s := range b {
				add("已知链路 "+strconv.Itoa(i+1), s)
			}
		}
		for _, g := range tree.Gaps {
			add("缺口", g)
		}
	}
	return t
}

type accessStart struct {
	host, scope, evidence string
	vlan                  int
}

func (v *accessView) paths(l located, to string) []path.AccessTree {
	var starts []accessStart
	if p, ok := l.Attachment(); ok {
		starts = append(starts, accessStart{host: p.Mgmt, vlan: p.VLAN})
	} else if l.VPC != nil && !l.ScopeAmbiguous {
		for _, p := range l.Access {
			starts = append(starts, accessStart{host: p.Mgmt, vlan: p.VLAN, evidence: "vpc_candidate"})
		}
	}
	if l.Overlay != nil {
		for _, m := range l.Overlay.Matches {
			for _, p := range m.APPorts {
				starts = append(starts, accessStart{host: p.Device.String()})
			}
			for _, p := range m.Ports {
				starts = append(starts, accessStart{host: p.Device.String(), vlan: p.VLAN})
			}
		}
	}
	for _, location := range l.Downstream {
		if p, ok := location.Attachment(); ok {
			starts = append(starts, accessStart{host: p.Mgmt, vlan: p.VLAN})
		}
	}
	if len(starts) == 0 {
		starts = v.manualStarts(l)
	}
	var trees []path.AccessTree
	seen := map[accessStart]bool{}
	for _, s := range starts {
		if seen[s] {
			continue
		}
		seen[s] = true
		site := v.options.site
		if d := v.v.Ledger.Device(s.host); d != nil && site == "" {
			site = d.Identity.Site
		}
		g := path.BuildAccessMap(v.v.Ledger, v.v.Graph, v.manual, site, cmp.Or(s.scope, v.options.scope), s.vlan)
		for _, tree := range traceAccess(g, s, to, l) {
			tree.StartEvidence, tree.Scope = s.evidence, cmp.Or(s.scope, v.options.scope)
			trees = append(trees, tree)
		}
	}
	return trees
}

// A gateway observed for this endpoint is a useful stopping point when
// the catalog has yet to identify a core in the scope.
func traceAccess(g *path.AccessMap, start accessStart, to string, l located) []path.AccessTree {
	if to == "" && !g.HasCore() && !l.ScopeAmbiguous && len(l.Gateways) > 0 {
		var result []path.AccessTree
		seen := map[string]bool{}
		for _, gw := range l.Gateways {
			if seen[gw.Mgmt] || gw.Mgmt == "" || gw.VLAN != 0 && start.vlan != 0 && gw.VLAN != start.vlan {
				continue
			}
			seen[gw.Mgmt] = true
			tree := g.Trace(start.host, gw.Mgmt)
			if len(tree.Branches) > 0 {
				tree.Reason = "当前范围未登记核心节点，已追踪至观测网关 " + gw.Device
				result = append(result, tree)
			}
		}
		if len(result) > 0 {
			return result
		}
	}
	return []path.AccessTree{g.Trace(start.host, to)}
}

// manualStarts uses exact management-address declarations first within each
// scope. A subnet only establishes where its declared gateway connects.
func (v *accessView) manualStarts(l located) []accessStart {
	ip, err := netip.ParseAddr(l.Query)
	if err != nil {
		return nil
	}
	var out []accessStart
	exact := map[string]bool{}
	for _, n := range v.manual.Nodes {
		if n.Mgmt != ip.Unmap().String() || !v.eligibleManualNode(n, l) {
			continue
		}
		exact[n.Scope] = true
		out = append(out, accessStart{host: n.ID, scope: n.Scope, vlan: v.options.vlan, evidence: "manual_node"})
	}
	for _, sub := range l.Subnets {
		if exact[sub.Scope] {
			continue
		}
		vlan := cmp.Or(v.options.vlan, sub.VLAN)
		if sub.Node != "" {
			evidence := "manual_subnet_node"
			if sub.Gateway != "" {
				evidence = "manual_gateway"
			}
			out = append(out, accessStart{host: sub.Node, scope: sub.Scope, vlan: vlan, evidence: evidence})
			continue
		}
		if sub.Gateway != "" {
			for _, n := range v.manual.Nodes {
				if n.Scope == sub.Scope && n.Mgmt == sub.Gateway {
					out = append(out, accessStart{host: n.ID, scope: sub.Scope, vlan: vlan, evidence: "manual_gateway"})
				}
			}
		}
	}
	return out
}

func (v *accessView) eligibleManualNode(n catalog.Node, l located) bool {
	f := v.options
	if f.scope != "" && n.Scope != f.scope {
		return false
	}
	if f.vlan != 0 || f.vni != 0 {
		if !slices.ContainsFunc(l.Subnets, func(s catalog.Subnet) bool { return s.Scope == n.Scope }) {
			return false
		}
	}
	if f.site == "" && f.fabric == "" && f.vrf == "" {
		return true
	}
	return slices.ContainsFunc(v.manual.Scopes, func(s catalog.Scope) bool {
		return s.ID == n.Scope && (f.site == "" || f.site == s.Site) && (f.fabric == "" || f.fabric == s.Fabric) && (f.vrf == "" || f.vrf == s.VRF)
	})
}

func (a *app) topologyMapCmd() *cobra.Command {
	var f locationFilter
	var o outFlags
	cmd := &cobra.Command{Use: "map", Short: "核对自动发现与人工登记的全网连接", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		v, err := a.accessView(cmd, f)
		if err != nil {
			return err
		}
		g := path.BuildAccessMap(v.v.Ledger, v.v.Graph, v.manual, f.site, f.scope, f.vlan)
		links := g.Relations()
		t := &report.Table{Columns: []string{"本端", "本端口", "对端", "对端口", "关系", "依据", "VLAN 承载"}}
		for _, s := range links {
			t.Add(v.nodeName(s.From.Node), s.From.Port, v.nodeName(s.To.Node), s.To.Port, relationLabel(s.Kind), relationLabel(s.Evidence), relationLabel(s.Carriage))
		}
		return emitRows(a, &o, "拓扑关系", t, links)
	}}
	f.mapFlags(cmd)
	o.add(cmd, 200)
	return cmd
}

// relationLabel translates machine codes at the terminal boundary.
func relationLabel(s string) string {
	if name := linkText[topology.State(s)]; name != "" {
		return name
	}
	switch s {
	case "physical":
		return "物理链路"
	case "manual":
		return "人工登记"
	case "conflict":
		return "证据冲突"
	case "verified":
		return "已核对"
	case "allowed":
		return "允许"
	case "blocked":
		return "阻断"
	case "unknown":
		return "待核实"
	case "":
		return "-"
	}
	return s
}

// human reports whether the chosen output allows explanatory lines.
func (a *app) human(o *outFlags) bool {
	format := a.outputFormat(o.format)
	return format == "" || format == "text" || format == "table"
}
