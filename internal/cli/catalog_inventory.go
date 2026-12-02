package cli

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/report"
	"github.com/gatework/netops/term"

	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/internal/bootstrap"
)

func (a *app) inventoryCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "inventory", Short: "同步与维护用于采集的设备清单"}
	var o outFlags
	var disabled bool
	list := &cobra.Command{Use: "list", Short: "列出有效设备与来源，支持查看已停用设备", Args: cobra.NoArgs, PreRunE: liveCatalogOnly, RunE: func(cmd *cobra.Command, _ []string) error {
		r, err := a.resources(cmd.Context(), true, false)
		if err != nil {
			return err
		}
		rows, err := r.InventoryRows(cmd.Context(), disabled)
		if err != nil {
			return err
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return invalid("无效的设备选择器: %w", err)
		}
		rows = slices.DeleteFunc(rows, func(d bootstrap.InventoryDevice) bool { return d.Disabled != disabled || !sel.Match(d.Device) })
		t := &report.Table{Columns: []string{"ID", "管理地址", "名称", "平台", "站点", "角色", "来源", "状态"}}
		for _, d := range rows {
			state := "启用"
			if d.Disabled {
				state = "停用"
			}
			labels := make([]string, 0, len(d.Sources))
			for _, src := range d.Sources {
				switch src {
				case "manual":
					labels = append(labels, "手工登记")
				case "override":
					labels = append(labels, "手工设置")
				default:
					labels = append(labels, src)
				}
			}
			t.Add(d.ID, d.Mgmt.String(), d.Name, d.Platform, d.Site, d.Role, strings.Join(labels, "、"), state)
		}
		return emitRows(a, &o, "清单设备", t, rows)
	}}
	o.add(list, 100)
	list.Flags().BoolVar(&disabled, "disabled", false, "列出已停用设备，可用 inventory restore <管理地址> 恢复")
	list.Flags().StringArray("select", nil, "按管理 IP、设备名或 site=hq 等条件筛选，可重复")
	cmd.AddCommand(list, a.showInventoryCmd(), &cobra.Command{Use: "sync", Short: "从 Netdisco 同步设备清单", Args: cobra.NoArgs, PreRunE: liveCatalogOnly, RunE: func(cmd *cobra.Command, _ []string) error {
		if a.offline {
			return invalid("inventory sync 需要连接 Netdisco，与 --offline 冲突")
		}
		r, err := a.resources(cmd.Context(), true, false)
		if err != nil {
			return err
		}
		stats, err := r.SyncInventory(cmd.Context())
		if err != nil {
			return err
		}
		if a.json {
			return a.invocation.WriteResult(struct {
				Operation string `json:"operation"`
				ID        string `json:"id"`
				Changes   any    `json:"changes"`
			}{"sync", "netdisco", stats}, nil)
		}
		if stats.Superseded {
			_, err = fmt.Fprintln(a.out(), "已保留较新的 Netdisco 清单，本次同步结果已过期")
			return err
		}
		_, err = fmt.Fprintf(a.out(), "Netdisco 清单已同步，来源新增 %d 台、更新 %d 台、移除 %d 台、未变 %d 台\n", stats.Added, stats.Updated, stats.Removed, stats.Unchanged)
		return err
	}})
	for _, action := range []string{"add", "update", "remove", "restore"} {
		cmd.AddCommand(a.editDeviceCmd(action))
	}
	return cmd
}

func inventorySourceName(source string) string {
	switch source {
	case "manual":
		return "手工登记"
	case "override":
		return "手工设置"
	default:
		return source
	}
}

func inventoryValues(d device.Device) map[string]string {
	fields := map[string]string{}
	for k, p := range catalog.DeviceFields(&d) {
		fields[k] = *p
	}
	var labels []string
	for _, k := range slices.Sorted(maps.Keys(d.Labels)) {
		labels = append(labels, k+"="+d.Labels[k])
	}
	fields["labels"] = strings.Join(labels, "、")
	return fields
}

func (a *app) showInventoryCmd() *cobra.Command {
	var o outFlags
	cmd := &cobra.Command{Use: "show <管理地址>", Short: "查看设备的有效字段、来源与手工设置", Args: cobra.ExactArgs(1), PreRunE: liveCatalogOnly, RunE: func(cmd *cobra.Command, args []string) error {
		addr, err := netip.ParseAddr(args[0])
		if err != nil {
			return invalid("管理地址无效: %w", err)
		}
		r, err := a.resources(cmd.Context(), true, false)
		if err != nil {
			return err
		}
		row, err := r.InventoryDetail(cmd.Context(), addr)
		if err != nil {
			return err
		}
		cols := []string{"字段", "有效值"}
		for _, source := range row.Sources {
			cols = append(cols, inventorySourceName(source))
		}
		t := &report.Table{Columns: cols}

		effective := inventoryValues(row.Device)
		inputs := make([]map[string]string, 0, len(row.Sources))
		for _, source := range row.Sources {
			inputs = append(inputs, inventoryValues(row.SourceValues[source]))
		}
		for _, k := range slices.Sorted(maps.Keys(effective)) {
			label := fieldHelp[k]
			if k == "labels" {
				label = "标签"
			}
			cells := []string{label, dash(effective[k])}
			for i, source := range row.Sources {
				raw := inputs[i][k]
				value := dash(raw)
				if raw == "" && (source == "manual" || source == "override") && slices.Contains(row.ManualFields, k) {
					value = "已置空"
				}
				cells = append(cells, value)
			}
			t.Add(cells...)
		}
		state := "启用"
		if row.Disabled {
			state = "停用"
		}
		return a.emit(&o, "清单设备", t, row, "管理地址 "+row.Mgmt.String()+"，"+state)
	}}
	addFormats(cmd, &o.format, "table", "table", "json", "csv", "markdown")
	return cmd
}

func liveCatalogOnly(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("batch") {
		return invalid("%s 操作当前清单或登记资料，不支持 --batch；请移除该参数", cmd.CommandPath())
	}
	return nil
}

func (a *app) catalogResult(action, id, title string) error {
	if a.json {
		return a.invocation.WriteResult(map[string]string{"operation": action, "id": id}, nil)
	}
	if action == "restore" && title == "清单设备" {
		_, err := fmt.Fprintf(a.out(), "已解除清单设备 %s 的停用标记。可用 swtele inventory list 查看当前采集目标\n", term.SingleLine(id))
		return err
	}
	if action == "remove" && title == "清单设备" {
		_, err := fmt.Fprintf(a.out(), "已停用清单设备 %s，可用 swtele inventory restore %s 恢复\n", term.SingleLine(id), term.SingleLine(id))
		return err
	}
	_, err := fmt.Fprintf(a.out(), "已%s%s %s\n", verb(action), title, term.SingleLine(id))
	return err
}

func inventoryChanges(cmd *cobra.Command, action string, src map[string]*string, inherit []string) ([]string, error) {
	var changed []string
	for key := range src {
		if cmd.Flags().Changed(key) {
			changed = append(changed, key)
		}
	}
	if cmd.Flags().Changed("labels") {
		changed = append(changed, "labels")
	}
	for _, key := range inherit {
		if src[key] == nil && key != "labels" {
			return nil, invalid("未知清单字段 %q", key)
		}
		if cmd.Flags().Changed(key) {
			return nil, invalid("字段 %q 不能同时设置并撤销", key)
		}
	}
	if action == "update" && len(changed) == 0 && len(inherit) == 0 {
		return nil, invalid("请指定要更新的字段")
	}
	return changed, nil
}

func (a *app) editDeviceCmd(action string) *cobra.Command {
	cmd := &cobra.Command{Use: action + " <管理地址>", Short: verb(action) + "清单设备", Args: cobra.ExactArgs(1), PreRunE: liveCatalogOnly}
	var inherit []string
	if action == "update" {
		cmd.Flags().StringSliceVar(&inherit, "inherit", nil, "撤销指定字段的手工值，重新采用清单来源，可用逗号分隔")
	}
	var in device.Device
	src := catalog.DeviceFields(&in)
	if action == "add" || action == "update" {
		for _, key := range slices.Sorted(maps.Keys(src)) {
			cmd.Flags().StringVar(src[key], key, "", fieldHelp[key])
		}
		cmd.Flags().StringToStringVar(&in.Labels, "labels", nil, "标签 key=value，可指定多个")
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		addr, err := netip.ParseAddr(args[0])
		if err != nil {
			return invalid("管理地址无效: %w", err)
		}
		changed, err := inventoryChanges(cmd, action, src, inherit)
		if err != nil {
			return err
		}
		r, err := a.resources(cmd.Context(), true, false)
		if err != nil {
			return err
		}
		err = r.EditDevice(cmd.Context(), action, addr, changed, func(d *device.Device) {
			target := catalog.DeviceFields(d)
			for _, key := range changed {
				if key == "labels" {
					d.Labels = in.Labels
				} else {
					*target[key] = *src[key]
				}
			}
		}, inherit...)
		if err != nil {
			return err
		}
		return a.catalogResult(action, addr.Unmap().String(), "清单设备")
	}
	return cmd
}
