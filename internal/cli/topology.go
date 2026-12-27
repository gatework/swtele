package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/topology"
)

var mismatchNames = map[string]string{"speed": "速率", "duplex": "双工", "mtu": "MTU", "pvid": "PVID", "vlans": "允许 VLAN"}

func (a *app) topologyCmd() *cobra.Command {
	var state, mismatch string
	var hops int
	var anyMismatch bool
	var o outFlags
	cmd := &cobra.Command{
		Use: "topology [选择器...]", Aliases: []string{"拓扑"}, Short: shortTopology,
		Example: "  swtele topology SW01 --hops 1           # 设备及一跳邻居\n" +
			"  swtele topology site=hq --format mermaid # 导出拓扑图\n" +
			"  swtele topology --state one-way          # 单向可见的链路\n" +
			"  swtele topology --mismatch vlans         # 两端允许 VLAN 不一致",
		RunE: func(cmd *cobra.Command, args []string) error {
			pred, err := topologyPredicate(state, mismatch, anyMismatch)
			if err != nil {
				return err
			}
			s, err := a.portTopologySession(cmd, args, false, max(1, hops))
			if err != nil {
				return err
			}
			devs := expand(s, hops)
			all := s.q.Links(devs)
			rows := query.Filter(all, pred)
			t := &report.Table{Columns: []string{"本端", "端口", "对端", "对端端口", "状态", "速率", "不一致", "本端发现协议", "对端发现协议"}}
			stats := map[topology.State]int{}
			for _, r := range rows {
				stats[r.Link.State]++
				sp := "-"
				if r.Local != nil {
					sp = speed(r.Local.Speed)
				}
				var diff []string
				for _, m := range query.Mismatches(r) {
					diff = append(diff, mismatchNames[m])
				}
				t.Add(r.Link.A.Device.Name(), r.Link.A.Port, peerName(r.Link.B), dash(r.Link.B.Port), linkText[r.Link.State], sp, dash(strings.Join(diff, "、")),
					dash(strings.Join(r.Link.Neighbor.ObservedProtocols(), "/")), dash(strings.Join(r.Link.Reversed().Neighbor.ObservedProtocols(), "/")))
			}
			format, w := a.outputFormat(o.format), a.out()
			if a.env.exportOut != nil {
				format, w = a.env.exportFormat, a.env.exportOut
			}
			if format == "dot" || format == "mermaid" {
				shown, err := selectedRows(&o, t, rows)
				if err != nil {
					return err
				}
				render := mermaid
				if format == "dot" {
					render = dot
				}
				if _, err = fmt.Fprint(w, render(shown)); err != nil || a.env.exportOut == nil {
					return err
				}
			}
			return emitProjected(a, &o, "拓扑", t, rows, summarizeLink,
				fmt.Sprintf("%s：双向确认 %d，单向 %d，共享网段 %d，非受管邻居 %d，对端未观测 %d", matched(len(rows), len(all), "条链路"),
					stats[topology.Confirmed], stats[topology.OneWay], stats[topology.Shared], stats[topology.Unmanaged], stats[topology.Unobserved]), s.dataNote())
		},
	}
	cmd.Flags().IntVar(&hops, "hops", 0, flagHops)
	cmd.Flags().StringVar(&state, "state", "", flagLinkState)
	cmd.Flags().StringVar(&mismatch, "mismatch", "", flagMismatch)
	cmd.Flags().BoolVar(&anyMismatch, "any-mismatch", false, flagAnyMismatch)
	o.add(cmd, 300, "dot", "mermaid")
	cmd.AddCommand(a.routingPeersCmd(), a.objectCmd("node", "手工节点"), a.objectCmd("link", "手工链路"), a.refreshable(a.topologyMapCmd(), dimsTopology, neighbors))
	return cmd
}

func topologyPredicate(state, mismatch string, anyMismatch bool) (query.Link, error) {
	var ps []query.Link
	if state != "" {
		if !slices.Contains([]string{"one-way", "shared", "unmanaged", "confirmed", "unobserved"}, state) {
			return nil, invalid("无效的链路状态 %q（可选 confirmed、one-way、shared、unmanaged、unobserved）", state)
		}
		ps = append(ps, query.LinkState(state))
	}
	if mismatch != "" && mismatchNames[mismatch] == "" {
		return nil, invalid("无效的 --mismatch %q（可选 speed、duplex、mtu、pvid、vlans）", mismatch)
	}
	if mismatch != "" || anyMismatch {
		ps = append(ps, query.Mismatch(mismatch))
	}
	return query.All(ps...), nil
}

func peerName(e topology.End) string {
	if e.Device != nil {
		return e.Device.Name()
	}
	return dash(e.Name)
}

// expand adds the managed neighbors within hops of the selection.
func expand(s *session, hops int) []*swtele.Device {
	in := map[*swtele.Device]bool{}
	out := append([]*swtele.Device(nil), s.devs...)
	for _, d := range out {
		in[d] = true
	}
	frontier := s.devs
	// The links incident to the selected devices already span the first hop.
	for range hops - 1 {
		var next []*swtele.Device
		for _, d := range frontier {
			for _, l := range s.v.Graph.LinksOf(d) {
				if l.B.Device != nil && !in[l.B.Device] && l.State != topology.Shared {
					in[l.B.Device] = true
					next = append(next, l.B.Device)
				}
			}
		}
		if len(next) == 0 {
			break
		}
		out = append(out, next...)
		frontier = next
	}
	return out
}

// Graph labels can repeat. A name alone identifies a local sighting.
type graphNodes map[string]string

func (nodes graphNodes) id(end topology.End, link topology.Link) string {
	var key string
	switch {
	case end.Device != nil:
		key = "managed:" + end.Device.Identity.Mgmt.String()
	case link.Neighbor.MgmtAddr.IsValid():
		key = "address:" + link.Neighbor.MgmtAddr.Unmap().String()
	case !link.Neighbor.ChassisMAC.IsZero():
		key = "mac:" + link.Neighbor.ChassisMAC.String()
	case link.Neighbor.ChassisID != "":
		key = "chassis:" + link.Neighbor.ChassisID
	default:
		key = fmt.Sprintf("neighbor:%q/%q/%q", link.A.Device.Identity.Mgmt, link.A.Port, end.Name)
	}
	if nodes[key] == "" {
		nodes[key] = fmt.Sprintf("n%d", len(nodes)+1)
	}
	return nodes[key]
}

var mermaidEscapes = strings.NewReplacer("#", "#35;", "\"", "#quot;", "|", "#124;", "<", "#60;", ">", "#62;", "\r", " ", "\n", " ")

func mermaid(rows []query.LinkRow) string {
	var b strings.Builder
	b.WriteString("graph LR\n")
	nodes := graphNodes{}
	for _, r := range rows {
		a, z := r.Link.A.Device.Name(), peerName(r.Link.B)
		var style, direction string
		switch r.Link.State {
		case topology.Confirmed:
			style, direction = "---", "↔"
		case topology.OneWay, topology.Unobserved:
			style, direction = "-.->", "→"
		case topology.Shared, topology.Unmanaged:
			style, direction = "-.-", "–"
		}
		fmt.Fprintf(&b, "  %s[\"%s\"] %s|%s %s %s| %s[\"%s\"]\n", nodes.id(r.Link.A, r.Link), mermaidEscapes.Replace(a), style, mermaidEscapes.Replace(r.Link.A.Port), direction, mermaidEscapes.Replace(r.Link.B.Port), nodes.id(r.Link.B, r.Link), mermaidEscapes.Replace(z))
	}
	return b.String()
}

func dot(rows []query.LinkRow) string {
	var b strings.Builder
	b.WriteString("graph swtele {\n  node [shape=box];\n")
	nodes := graphNodes{}
	declared := map[string]bool{}
	for _, r := range rows {
		style := "solid"
		if r.Link.State != topology.Confirmed {
			style = "dashed"
		}
		direction := "none"
		if r.Link.State == topology.OneWay {
			direction = "forward"
		}
		local, remote := nodes.id(r.Link.A, r.Link), nodes.id(r.Link.B, r.Link)
		for _, end := range []struct{ id, label string }{{local, r.Link.A.Device.Name()}, {remote, peerName(r.Link.B)}} {
			if !declared[end.id] {
				fmt.Fprintf(&b, "  %s [label=%q];\n", end.id, end.label)
				declared[end.id] = true
			}
		}
		fmt.Fprintf(&b, "  %s -- %s [label=%q, style=%s, dir=%s];\n", local, remote, r.Link.A.Port+" - "+r.Link.B.Port, style, direction)
	}
	b.WriteString("}\n")
	return b.String()
}

func (a *app) discoverCmd() *cobra.Command {
	var o outFlags
	cmd := &cobra.Command{
		Use: "discover [选择器...]", Aliases: []string{"发现"}, Short: shortDiscover,
		Example: "  swtele discover                       # LLDP/CDP 看到但不在台账中的网络设备\n" +
			"  swtele discover --format yaml > candidates.yml  # 核对后合入设备清单",
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.session(cmd, args, false)
			if err != nil {
				return err
			}
			rows := s.v.Graph.DiscoverFrom(s.v.Ledger, s.devs)
			t := &report.Table{Columns: []string{"名称", "管理地址", "推断平台", "型号", "见于", "端口数"}}
			for _, c := range rows {
				mgmt := "-"
				if c.Mgmt.IsValid() {
					mgmt = c.Mgmt.String()
				}
				first := c.SeenBy[0]
				t.Add(c.Name, mgmt, dash(c.Platform), dash(c.Model), first.Device.Name()+" "+first.Port, fmt.Sprint(len(c.SeenBy)))
			}
			if a.outputFormat(o.format) == "yaml" || a.env.exportOut != nil {
				shown, err := selectedRows(&o, t, rows)
				if err != nil {
					return err
				}
				w := a.out()
				if a.env.exportOut != nil {
					w = a.env.exportOut
				}
				if _, err = fmt.Fprint(w, inventoryYAML(shown)); err != nil || a.env.exportOut == nil {
					return err
				}
			}
			return emitProjected(a, &o, "待纳管设备", t, rows, summarizeDiscovery, fmt.Sprintf("共 %d 台；--format yaml 输出候选清单（无管理地址的以注释列出）", len(rows)), s.dataNote())
		},
	}
	o.add(cmd, 300, "yaml")
	return cmd
}

// inventoryYAML renders candidates as netops inventory entries; those
// without a management address are listed as comments to fill in.
func inventoryYAML(cs []topology.Candidate) string {
	var b strings.Builder
	b.WriteString("# swtele discover：核对候选设备及推断平台后合入设备清单\n")
	if slices.ContainsFunc(cs, func(c topology.Candidate) bool { return c.Mgmt.IsValid() }) {
		b.WriteString("devices:\n")
	} else {
		b.WriteString("devices: []\n")
	}
	for _, c := range cs {
		platform := cmp.Or(c.Platform, "unknown")
		if !c.Mgmt.IsValid() {
			fmt.Fprintf(&b, "  # - {name: %q, platform: %s}  # 邻居未通告管理地址\n", c.Name, platform)
			continue
		}
		fmt.Fprintf(&b, "  - {id: %s, name: %q, mgmt: %s, platform: %s}\n", c.Mgmt, c.Name, c.Mgmt, platform)
	}
	return b.String()
}

type linkSummary struct {
	From          portEnd            `json:"from"`
	To            portEnd            `json:"to"`
	State         topology.State     `json:"state"`
	Speed         swtele.Opt[uint64] `json:"speed_bps"`
	FromProtocols []string           `json:"from_protocols,omitempty"`
	ToProtocols   []string           `json:"to_protocols,omitempty"`
	Mismatches    []string           `json:"mismatches,omitempty"`
}

func summarizeLink(r query.LinkRow) linkSummary {
	s := linkSummary{From: observedEnd(r.Link.A), To: observedEnd(r.Link.B), State: r.Link.State, Mismatches: query.Mismatches(r)}
	s.FromProtocols, s.ToProtocols = r.Link.Neighbor.ObservedProtocols(), r.Link.Reversed().Neighbor.ObservedProtocols()
	if r.Local != nil {
		s.Speed = r.Local.Speed
	}
	return s
}

type discoverySummary struct {
	topology.Candidate
	Ports []portEnd `json:"seen_by"`
}

func summarizeDiscovery(c topology.Candidate) discoverySummary {
	s := discoverySummary{Candidate: c}
	for _, e := range c.SeenBy {
		s.Ports = append(s.Ports, observedEnd(e))
	}
	return s
}
