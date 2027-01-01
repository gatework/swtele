package cli

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/report"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
)

func (a *app) locateCmd() *cobra.Command {
	var why, exactOnly bool
	var f locationFilter
	var o outFlags
	cmd := &cobra.Command{
		Use: "locate <IP|MAC>...", Aliases: []string{"定位"}, Short: shortLocate, Args: cobra.MinimumNArgs(1),
		Example: "  swtele locate 192.0.2.10\n  swtele locate 192.0.2.10 192.0.2.11 --format csv\n  swtele locate 7c7a-3c7b-31e2 --why",
		RunE: func(cmd *cobra.Command, args []string) error {
			view, err := a.accessView(cmd, f, args...)
			if err != nil {
				return err
			}
			s := view.session
			all := make([]located, 0, len(args))
			for _, q := range args {
				l, err := view.resolve(cmd.Context(), q)
				if err != nil {
					return err
				}
				if s.selected && l.Confidence == locate.Unknown {
					l.Notes = append(l.Notes, "仅查询所选设备。设备筛选可能排除了网关的 ARP 记录，当前范围内无法确认接入位置。")
				}
				if exactOnly && l.Level != string(locate.Exact) {
					continue
				}
				all = append(all, l)
			}
			if len(all) == 1 && !o.paged() && (o.format == "table" || o.format == "text") && !a.json {
				a.printLocation(s, all[0], why)
				if len(args) == 1 {
					return a.locationFollowUp(cmd, s, all[0], f, why)
				}
				return nil
			}
			t := locationTable(all, s, why)
			if a.outputFormat(o.format) == "json" {
				shown, err := selectedRows(&o, t, all)
				if err != nil {
					return err
				}
				return a.writePage(&o, len(all), locations(shown))
			}
			return emitRows(a, &o, "终端定位", t, all, s.dataNote())
		},
	}
	f.flags(cmd)
	cmd.Flags().BoolVar(&why, "why", false, flagWhy)
	cmd.Flags().BoolVar(&exactOnly, "exact-only", false, flagExactOnly)
	o.add(cmd, 0)
	return cmd
}

func locationTable(all []located, s *session, why bool) *report.Table {
	t := &report.Table{Columns: []string{"查询", "IP", "MAC", "结论", "接入设备", "接入端口", "VLAN", "端口描述", "下游设备", "网关", "补充证据"}}
	for _, l := range all {
		var devs, ports, vlans, descs, peers []string
		for _, p := range l.Access {
			devs = append(devs, p.Device)
			ports = append(ports, p.Interface)
			vlans = append(vlans, strconv.Itoa(p.VLAN))
			descs = append(descs, dash(p.Desc))
			for _, peer := range p.Peers {
				peers = append(peers, accessPeerText(peer))
			}
		}
		var gws []string
		for _, g := range l.Gateways {
			gws = append(gws, g.Device)
		}
		cell := func(values []string) string { return dash(strings.Join(values, "、")) }
		details := append(candidateLines(l.Location), l.extraLines(s, why)...)
		t.Add(l.Query, ipText(l.Location), dash(l.MAC.String()), l.conclusion(), cell(devs), cell(ports), cell(vlans), cell(descs), cell(peers), cell(gws), cell(details))
	}
	return t
}

func ipText(l locate.Location) string {
	if l.IP.IsValid() {
		return l.IP.String()
	}
	return "-"
}

func candidateLines(l locate.Location) []string {
	var rows []string
	for _, p := range l.Candidates {
		rows = append(rows, fmt.Sprintf("%s %s（%s）", p.Device, p.Interface, p.Reason))
	}
	return rows
}

func (a *app) locationFollowUp(cmd *cobra.Command, s *session, l located, f locationFilter, why bool) error {
	if args, params := bindingLookup(l, f); args != nil {
		if why && params["target"] != nil {
			return nil // The current read already includes the complete list of bindings.
		}
		return a.followUp(cmd, s, nil, args...)
	}
	return a.endpointFollowUp(cmd, s, nil, l.Query)
}

func (a *app) printLocation(s *session, answer located, why bool) {
	l := answer.Location
	w := a.out()
	fmt.Fprintf(w, "%s：%s\n", l.Query, answer.conclusion())
	fmt.Fprintf(w, "  地址：IP %s，MAC %s", ipText(l), dash(l.MAC.String()))
	if l.MAC.LocallyAdministered() && !l.MAC.Multicast() {
		fmt.Fprint(w, "（本地管理地址）")
	} else if v := s.r.OUI[l.OUI]; v != "" {
		fmt.Fprintf(w, "（%s）", v)
	} else if l.OUI != "" {
		fmt.Fprintf(w, "（OUI %s）", l.OUI)
	}
	fmt.Fprintln(w)
	if l.Confidence == locate.Device {
		fmt.Fprintf(w, "  该地址属于网络设备 %s", l.Device)
		if l.Interface != "" {
			fmt.Fprintf(w, " 的 %s", l.Interface)
		}
		fmt.Fprintln(w)
	}
	for _, p := range l.Access {
		if l.Confidence == locate.Device {
			fmt.Fprintf(w, "  上联：%s（%s）%s\n", p.Device, p.Mgmt, p.Interface)
		} else {
			label := "接入交换机"
			if len(l.Access) > 1 {
				label = "MAC 学习口"
			}
			printAccess(w, label, p)
			for _, peer := range p.Peers {
				fmt.Fprintf(w, "  下游设备：%s\n", accessPeerText(peer))
			}
		}
	}
	for _, line := range answer.extraLines(s, why) {
		fmt.Fprintf(w, "  %s\n", line)
	}
	for _, candidate := range candidateLines(l) {
		fmt.Fprintf(w, "  候选：%s\n", candidate)
	}
	if len(l.ConflictingMACs()) > 0 {
		for i, binding := range l.Bindings {
			if i == 5 && !why {
				fmt.Fprintln(w, "  更多绑定请用 --why 查看")
				break
			}
			fmt.Fprintf(w, "  ARP 观测　%s　来自 %s　%s\n", binding.MAC, term.SingleLine(binding.Mgmt), term.SingleLine(binding.Interface))
		}
	}
	printGateways(w, l, why)
	printPath(w, l, why)
	for _, n := range l.Notes {
		fmt.Fprintf(w, "  提示：%s\n", n)
	}
	fmt.Fprintln(w, s.dataNote())
}

func accessPeerText(p locate.Peer) string {
	kind := "邻居"
	if p.Kind == locate.PeerAP {
		kind = "AP"
	}
	name := strings.TrimSpace(kind + " " + p.Name)
	if p.Model != "" {
		name += "（" + p.Model + "）"
	}
	if p.Port != "" {
		name += "，远端口 " + p.Port
	}
	if p.Protocol != "" {
		name += "（" + strings.ToUpper(p.Protocol) + "）"
	}
	return name
}

func printAccess(w io.Writer, label string, p locate.Port) {
	line := fmt.Sprintf("  %s：%s（%s）%s", label, p.Device, p.Mgmt, p.Interface)
	if p.VLAN > 0 {
		line += fmt.Sprintf("，VLAN %d", p.VLAN)
	}
	if p.Speed > 0 {
		line += "，速率 " + speed(swtele.Some(p.Speed))
	}
	if p.Desc != "" {
		line += "，描述 " + p.Desc
	}
	if p.MACs > 1 {
		line += fmt.Sprintf("，该口学到 %d 个 MAC", p.MACs)
	}
	if p.Neighbor != "" && len(p.Peers) == 0 {
		line += "，对端 " + p.Neighbor
	}
	fmt.Fprintln(w, line)
}

func printGateways(w io.Writer, l locate.Location, why bool) {
	for _, g := range l.Gateways {
		line := fmt.Sprintf("  网关：%s（%s）%s", g.Device, g.Mgmt, g.Interface)
		if g.VLAN > 0 {
			line += fmt.Sprintf("，VLAN %d", g.VLAN)
		}
		if g.VRF != "" {
			line += "，VRF " + g.VRF
		}
		fmt.Fprintln(w, line)
	}
	if len(l.Gateways) == 0 && len(l.Seen) > 0 {
		fmt.Fprintln(w, "  网关：不在台账中（只有同网段交换机的 ARP 表见到该地址）")
	}
	if n := len(l.Seen); n > 0 {
		if why {
			for _, g := range l.Seen {
				fmt.Fprintf(w, "  ARP 见于：%s（%s）%s\n", g.Device, g.Mgmt, g.Interface)
			}
		} else {
			fmt.Fprintf(w, "  另有 %d 台设备的 ARP 表见到该地址（--why 展开）\n", n)
		}
	}
}

func printPath(w io.Writer, l locate.Location, why bool) {
	if why {
		for _, p := range l.Path {
			fmt.Fprintf(w, "  互联口学习记录：%s %s（%s，%d 个 MAC）→ %s\n", p.Device, p.Interface, roleName(p.Role), p.MACs, dash(p.Neighbor))
		}
	} else if len(l.Path) > 0 {
		fmt.Fprintf(w, "  另有 %d 个互联口学到该 MAC（--why 展开学习记录）\n", len(l.Path))
	}
}

func distinctLines(lines []string) []string {
	slices.Sort(lines)
	return slices.Compact(lines)
}

func roleName(role string) string {
	for k, v := range roleText {
		if string(k) == role {
			return v
		}
	}
	return role
}

type locations []located

func (rows locations) ResultStatus() string {
	for _, r := range rows {
		switch r.Level {
		case string(locate.Exact), string(locate.Shared), string(locate.Device), "wireless_ap", "leaf_port", "vpc":
		default:
			return "partial"
		}
	}
	return "ok"
}
