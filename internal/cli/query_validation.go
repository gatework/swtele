package cli

import (
	"math"
	"net/netip"
	"time"

	"github.com/spf13/cobra"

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
		{"score-below", 0, 100}, {"limit", 0, math.MaxInt}, {"hops", 0, math.MaxInt},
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
