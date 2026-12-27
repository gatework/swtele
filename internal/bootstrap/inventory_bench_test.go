package bootstrap

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele/internal/workflow"
)

// BenchmarkInventoryTargets measures repeated selection from one configured fleet.
func BenchmarkInventoryTargets(b *testing.B) {
	for _, size := range []int{256, 4096} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			var file strings.Builder
			file.WriteString("defaults: {platform: h3c}\ndevices:\n")
			addr := netip.MustParseAddr("2001:db8::1")
			for i := range size {
				fmt.Fprintf(&file, "  - {mgmt: %q, labels: {rack: r%d}}\n", addr.String(), i)
				addr = addr.Next()
			}
			dir := b.TempDir()
			path := filepath.Join(dir, "inventory.yml")
			if err := os.WriteFile(path, []byte(file.String()), 0o600); err != nil {
				b.Fatal(err)
			}
			r := &Resources{App: &workflow.App{}, Data: dir}
			if err := wireInventory(b.Context(), r, path, nil, false, false); err != nil {
				b.Fatal(err)
			}
			sel, err := device.ParseSelector(fmt.Sprintf("label:rack=r%d", size-1))
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				got, err := r.App.Refresher.Targets(sel, nil)
				if err != nil || len(got) != 1 {
					b.Fatalf("matched %d: %v", len(got), err)
				}
			}
		})
	}
}
