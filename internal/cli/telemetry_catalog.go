package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/swtele/internal/workflow"
)

func (a *app) telemetryCatalogCmd() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use: "catalog", Short: "查看支持的遥测维度、模型表和指标比较条件", Args: cobra.NoArgs,
		Example: "  swtele telemetry catalog --json",
		RunE: func(_ *cobra.Command, _ []string) error {
			c := workflow.CatalogTelemetry()
			if a.outputFormat(format) == "json" {
				return a.invocation.WriteResult(c, nil)
			}
			w := a.out()
			fmt.Fprintf(w, "支持 %d 个维度，%d 个指标。实际覆盖请核对批次。\n", len(c.Dimensions), len(c.Metrics))
			fmt.Fprintln(w, "维度\t内容\t模型表")
			for _, d := range c.Dimensions {
				fmt.Fprintf(w, "%s\t%s\t%s\n", d.Dimension, d.Title, dash(strings.Join(d.Tables, ",")))
			}
			fmt.Fprintln(w, "指标\t名称\t范围\t单位\t比较条件")
			for _, m := range c.Metrics {
				scope, comparison := "设备", "两次观测之差"
				if m.Scope == "port" {
					scope = "端口"
				}
				if m.Kind == "counter" {
					comparison = "计数增长，清零后重建基线"
				}
				if m.WindowRequired {
					comparison = "两次观测需有相同的统计窗口"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", m.Metric, m.Title, scope, m.Unit, comparison)
			}
			fmt.Fprintln(w, "用 swtele telemetry summary --metric <指标> 查看全网分布。")
			return nil
		},
	}
	addFormats(cmd, &format, "text", "text", "json")
	return cmd
}
