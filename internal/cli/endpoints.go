package cli

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/query"
)

type endpointFilters struct {
	vlan, movesAbove            int
	subnet, oui, desc, port     string
	newSince, movedSince        string
	behindUnmanaged, ipConflict bool
}

func (f *endpointFilters) add(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.IntVar(&f.vlan, "vlan", 0, flagEPVLAN)
	fl.StringVar(&f.subnet, "subnet", "", flagSubnet)
	fl.StringVar(&f.oui, "oui", "", flagOUI)
	fl.StringVar(&f.desc, "desc", "", flagEPDesc)
	fl.StringVar(&f.port, "port", "", flagPort)
	fl.BoolVar(&f.behindUnmanaged, "behind-unmanaged", false, flagBehindUnmanaged)
	fl.StringVar(&f.newSince, "new-since", "", flagNewSince)
	fl.StringVar(&f.movedSince, "moved-since", "", flagMovedSince)
	fl.IntVar(&f.movesAbove, "moves-above", 0, flagMovesAbove)
	fl.BoolVar(&f.ipConflict, "ip-conflict", false, flagIPConflict)
}

func (f *endpointFilters) predicate(cmd *cobra.Command) (query.Endpoint, error) {
	var ps []query.Endpoint
	if f.vlan > 0 {
		ps = append(ps, query.OnVLAN(f.vlan))
	}
	if f.subnet != "" {
		p, err := catalog.ParsePrefix(f.subnet)
		if err != nil {
			return nil, invalid("无效的网段 %q（形如 192.0.2.0/24）", f.subnet)
		}
		ps = append(ps, query.InSubnet(p))
	}
	if f.oui != "" {
		ps = append(ps, query.OUIPrefix(f.oui))
	}
	if f.desc != "" {
		ps = append(ps, query.PortDesc(f.desc))
	}
	if f.behindUnmanaged {
		ps = append(ps, query.BehindUnmanaged())
	}
	if f.ipConflict {
		ps = append(ps, query.IPConflict())
	}
	if cmd.Flags().Changed("moves-above") {
		ps = append(ps, query.MovesAbove(f.movesAbove))
	}
	return query.All(ps...), nil
}

func (f *endpointFilters) historyPredicate() (func(time.Time) query.Endpoint, error) {
	newAge, err := parseAge(f.newSince)
	if err != nil {
		return nil, err
	}
	movedAge, err := parseAge(f.movedSince)
	if err != nil {
		return nil, err
	}
	return func(at time.Time) query.Endpoint {
		var ps []query.Endpoint
		if f.newSince != "" {
			ps = append(ps, query.NewSince(newAge, at))
		}
		if f.movedSince != "" {
			ps = append(ps, query.MovedSince(movedAge, at))
		}
		return query.All(ps...)
	}, nil
}

func (a *app) endpointsCmd() *cobra.Command {
	var f endpointFilters
	var o outFlags
	cmd := &cobra.Command{
		Use: "endpoints [选择器...]", Aliases: []string{"终端"}, Short: shortEndpoints,
		Example: "  swtele endpoints SW01                   # 某台接入交换机下的终端\n" +
			"  swtele endpoints --vlan 130 --format csv\n" +
			"  swtele endpoints --behind-unmanaged      # 接在 AP、桌面交换机之后的终端\n" +
			"  swtele endpoints --new-since 1d          # 一天内首次出现的终端\n" +
			"  swtele endpoints --ip-conflict           # 同一 IP 有多个 MAC",
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("port") && swtele.InterfaceKey(f.port) == "" {
				return invalid("--port 需要指定端口名")
			}
			pred, err := f.predicate(cmd)
			if err != nil {
				return err
			}
			historyFilter, err := f.historyPredicate()
			if err != nil {
				return err
			}
			s, err := a.session(cmd, args, false)
			if err != nil {
				return err
			}
			if s.runtime && (f.newSince != "" || f.movedSince != "" || cmd.Flags().Changed("moves-above")) {
				return invalid("终端历史筛选需要已保存的批次，请指定 --batch")
			}
			all, err := s.endpointRows(cmd.Context(), f.port)
			if err != nil {
				return err
			}
			rows := query.Filter(all, query.All(pred, historyFilter(s.v.Ledger.At)))
			t := &report.Table{Columns: []string{"IP", "MAC", "厂商", "VLAN", "接入设备与端口", "对端", "端口描述", "结论", "首次出现", "迁移"}}
			for _, r := range rows {
				first, moves := "-", "-"
				if r.Record != nil {
					first = s.clk.time(r.Record.First)
					if n := len(r.Record.Moves); n > 0 {
						moves = strconv.Itoa(n)
					}
				}
				t.Add(r.IP.String(), r.MAC.String(), endpointVendor(r), vlanNum(r.VLAN), attachmentPorts(r.Sighting.Device, r.Sighting.Port, r.Ports), attachmentPeers(r.Peers, r.Associations, r.Level), portDesc(r.Port),
					locationLevel(r.Level, r.Confidence), first, moves)
			}
			notes := []string{matched(len(rows), len(all), "个终端")}
			if s.r.OUI == nil {
				notes = append(notes, "未配置 oui_file，全球单播地址显示 OUI 前缀")
			}
			return emitProjected(a, &o, "终端清单", t, rows, endpointResult, append(notes, s.dataNote())...)
		},
	}
	f.add(cmd)
	o.add(cmd, 300)
	return cmd
}

func (s *session) endpointRows(ctx context.Context, port string) ([]query.EndpointRow, error) {
	var hist []locate.Record
	var err error
	if s.runtime {
		hist, err = s.r.EndpointRecords(ctx, "", "", "")
	} else {
		hist, err = s.r.Archive().EndpointRecords(ctx, s.v.Manifest)
	}
	if err != nil {
		return nil, err
	}
	in := map[string]bool{}
	for _, d := range s.devs {
		in[d.Identity.Mgmt.String()] = true
	}
	var seen []locate.Sighting
	rowsAtBatch, err := s.r.EndpointObservations(ctx, s.v)
	if err != nil {
		return nil, err
	}
	all := len(s.devs) == s.v.Ledger.Len()
	for _, x := range rowsAtBatch {
		if selectedEndpoint(x, in, all) {
			seen = append(seen, x)
		}
	}
	rows := s.q.Endpoints(seen, hist, s.r.OUI)
	if port == "" {
		return rows, nil
	}
	// Retain conflict counts across ports and keep each candidate set intact.
	// Both device and port constraints must match the same attachment.
	key := swtele.InterfaceKey(port)
	return query.Filter(rows, func(row query.EndpointRow) bool {
		if in[row.Mgmt] && swtele.InterfaceKey(row.Sighting.Port) == key {
			return true
		}
		return slices.ContainsFunc(row.Ports, func(p locate.Port) bool {
			return in[p.Mgmt] && swtele.InterfaceKey(p.Interface) == key
		})
	}), nil
}

func endpointVendor(r query.EndpointRow) string {
	if r.MAC.LocallyAdministered() && !r.MAC.Multicast() {
		return "本地管理地址"
	}
	if r.Vendor != "" {
		return r.Vendor
	}
	return dash(r.MAC.OUI())
}

func selectedEndpoint(s locate.Sighting, hosts map[string]bool, all bool) bool {
	if s.Mgmt == "" && len(s.Ports) == 0 {
		return all || slices.ContainsFunc(s.Bindings, func(b locate.Binding) bool { return hosts[b.Mgmt] }) || slices.ContainsFunc(s.Associations, func(e locate.Association) bool { return hosts[e.Device.String()] })
	}
	return hosts[s.Mgmt] || slices.ContainsFunc(s.Ports, func(p locate.Port) bool { return hosts[p.Mgmt] })
}

type endpointDTO struct {
	locate.Sighting
	Vendor       string    `json:"vendor,omitempty"`
	First        time.Time `json:"first,omitzero"`
	Last         time.Time `json:"last,omitzero"`
	Moves        int       `json:"moves"`
	SameIP       int       `json:"same_ip"`
	BindingCount int       `json:"binding_count"`
}

func endpointResult(row query.EndpointRow) endpointDTO {
	result := endpointDTO{Sighting: row.Sighting, Vendor: row.Vendor, SameIP: row.SameIP}
	result.BindingCount = len(result.Bindings)
	result.Bindings = nil
	if row.Record != nil {
		result.First, result.Last, result.Moves = row.Record.First, row.Record.Last, len(row.Record.Moves)
	}
	return result
}

func vlanNum(v int) string {
	if v <= 0 {
		return "-"
	}
	return strconv.Itoa(v)
}

func portDesc(i *swtele.Interface) string {
	if i == nil {
		return "-"
	}
	return dash(i.Desc)
}
