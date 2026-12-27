package cli

import (
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/swtele"
)

type numericRange[T int | float64] struct {
	name     string
	min, max T
}

func checkBounds[T int | float64](cmd *cobra.Command, get func(string) (T, error), bounds []numericRange[T]) error {
	for _, bound := range bounds {
		if !cmd.Flags().Changed(bound.name) {
			continue
		}
		n, err := get(bound.name)
		if err != nil {
			return err
		}
		if !(n >= bound.min && n <= bound.max) {
			return invalid("--%s 需要取值范围内的有限数值", bound.name)
		}
	}
	return nil
}

// Validate selectors and bounds before a query can refresh a device or open an export.
func validateQuery(cmd *cobra.Command, args []string) error {
	flags := cmd.Flags()
	for _, name := range []string{
		"speed", "speed-below", "severity", "idle", "flapping", "new-since", "moved-since", "stale-config",
	} {
		if flag := flags.Lookup(name); flag != nil && flag.Changed && strings.TrimSpace(flag.Value.String()) == "" {
			return invalid("--%s 需要指定取值", name)
		}
	}
	if flags.Changed("category") {
		category, _ := flags.GetString("category")
		if !assess.Category(category).Valid() {
			return invalid("无效的发现类别 %q", category)
		}
	}
	if live, _ := flags.GetBool("live"); live {
		newOnly, _ := flags.GetBool("new")
		resolved, _ := flags.GetBool("resolved")
		if newOnly || resolved {
			return invalid("比较风险变化需要已保存的批次，不能与 --live 组合")
		}
		if flags.Changed("new-since") || flags.Changed("moved-since") || flags.Changed("moves-above") {
			return invalid("终端历史筛选需要已保存的批次，不能与 --live 组合")
		}
	}
	switch cmd.CommandPath() {
	case "swtele path", "swtele locate", "swtele path access", "swtele history":
		for _, q := range args {
			if ip, err := netip.ParseAddr(q); err == nil && ip.Zone() == "" {
				continue
			}
			if mac, err := swtele.ParseMAC(q); err == nil && !mac.IsZero() {
				continue
			}
			return invalid("无法识别地址 %q，请输入 IP 或 MAC 地址", q)
		}
	}
	if err := checkBounds(cmd, cmd.Flags().GetInt, []numericRange[int]{
		{"score-below", 0, 100}, {"limit", 0, math.MaxInt}, {"offset", 0, math.MaxInt}, {"hops", 0, math.MaxInt},
		{"free-below", 0, math.MaxInt}, {"idle-days", 1, int(math.MaxInt64 / int64(24*time.Hour))},
		{"batches", 1, math.MaxInt}, {"macs-above", 0, math.MaxInt}, {"moves-above", 0, math.MaxInt},
		{"vlan", 0, 4094}, {"vni", 0, 16777215},
	}); err != nil {
		return err
	}
	return checkBounds(cmd, cmd.Flags().GetFloat64, []numericRange[float64]{
		{"cpu-above", 0, 100}, {"mem-above", 0, 100}, {"util-above", 0, 100}, {"rate-above", 0, 1},
		{"margin-below", -math.MaxFloat64, math.MaxFloat64}, {"abnormal-margin", -math.MaxFloat64, math.MaxFloat64},
		{"abnormal-spread", 0, math.MaxFloat64},
	})
}
