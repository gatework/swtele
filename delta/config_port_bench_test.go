package delta_test

import (
	"fmt"
	"testing"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
)

func BenchmarkComparePorts(b *testing.B) {
	for _, n := range []int{48, 1024} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			before, after := portPair()
			for i := 2; i <= n; i++ {
				p, q := *before.Config.Ports[portAlias], *after.Config.Ports[canonicalPort]
				before.Config.Ports[fmt.Sprintf("GE1/0/%d", i)] = &p
				after.Config.Ports[fmt.Sprintf("GigabitEthernet1/0/%d", i)] = &q
			}
			after.Config.Ports[canonicalPort].Shutdown = swtele.Some(true)
			b.ReportAllocs()
			for b.Loop() {
				changes, gaps := delta.ComparePorts(before, after, "")
				if len(changes) != 1 || len(gaps) != 0 {
					b.Fatalf("changes=%d, gaps=%d", len(changes), len(gaps))
				}
			}
		})
	}
}
