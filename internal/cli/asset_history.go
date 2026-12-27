package cli

import (
	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/report"
)

func (a *app) assetHistoryCmd() *cobra.Command {
	var from, to string
	var o outFlags
	cmd := &cobra.Command{Use: "history", Short: "查看逐批次设备型号、软件、序列号和光模块观测", Args: cobra.NoArgs,
		Example: "  swtele assets history --environment lab --select id=leaf1 --from 2026-01-01 --json",
		RunE: func(cmd *cobra.Command, _ []string) error {
			sel, err := deviceSelector(cmd)
			if err != nil {
				return err
			}
			r, err := a.resources(cmd.Context(), true, true)
			if err != nil {
				return err
			}
			start, err := queryTime(from, r.Location)
			if err != nil {
				return err
			}
			end, err := queryTime(to, r.Location)
			if err != nil {
				return err
			}
			if !start.IsZero() && !end.IsZero() && !start.Before(end) {
				return invalid("--from 必须早于 --to")
			}
			rows, err := r.Assets(cmd.Context(), a.batch, start, end, sel)
			if err != nil {
				return friendly(err)
			}
			t := &report.Table{Columns: []string{"批次", "设备", "地址", "型号", "版本", "序列号", "证据"}}
			for _, v := range rows {
				t.Add(v.Batch, v.Device.ID, v.Device.Mgmt.String(), v.Model, v.Version, v.Serial, v.Status)
				if v.Status != "observed" {
					a.readErr = ncli.ErrNoData
				}
			}
			return emitRows(a, &o, "资产历史", t, rows)
		}}
	cmd.Flags().StringVar(&from, "from", "", "起始时间（含，RFC3339 或日期）")
	cmd.Flags().StringVar(&to, "to", "", "结束时间（不含，RFC3339 或日期）")
	o.add(cmd, 100)
	return selectable(cmd)
}
