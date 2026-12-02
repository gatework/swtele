package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/term"

	"github.com/gatework/swtele/internal/bootstrap"
)

func (a *app) inventoryCmd() *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use: "inventory", Short: "列出设备清单中的设备", Args: cobra.NoArgs,
		Example: `  swtele inventory --select site=hq --exclude 'hostname=LAB-*'
  swtele inventory --select platform=cisco_nxos --exclude id=lab-core --json`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sel, err := deviceSelection(cmd, nil)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("file") && file == "" {
				return invalid("--file 需要设备清单路径")
			}
			inv, err := bootstrap.ReadInventory(cmd.Context(), nboot.Env{Home: a.env.Home, Environ: a.env.Environ}, a.config, a.noSettings, file)
			if err != nil {
				return fmt.Errorf("%w: %w", nboot.ErrConfig, err)
			}
			rows := inv.Select(sel)
			if a.json {
				return a.invocation.WriteResult(rows, nil)
			}
			t := term.NewTable("ID", "设备名", "管理地址", "平台", "厂商", "型号", "站点", "角色")
			for _, d := range rows {
				t.Add(d.ID, d.Name, d.Mgmt.String(), d.Platform, d.Vendor, d.Model, d.Site, d.Role)
			}
			_, err = t.Render(cmd.OutOrStdout(), 0)
			return err
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "直接读取设备清单 YAML 文件")
	cmd.Flags().StringArray("select", nil, "纳入设备，可重复")
	return cmd
}
