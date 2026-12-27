package workflow

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
)

// BenchmarkRoundInput reproduces normalization of a full device command plan.
func BenchmarkRoundInput(b *testing.B) {
	c := capture.Capture{Host: netip.MustParseAddr("192.0.2.1"), Prompt: "<sw>"}
	at := time.Unix(123456, 0)
	for i := range 96 {
		c.Outputs = append(c.Outputs, capture.Output{Command: fmt.Sprintf("show table %d", i), Raw: "entry 1\r\n<sw>", Prompt: c.Prompt, RecordedAt: at})
	}
	b.ReportAllocs()
	for b.Loop() {
		if got := onlineInput(capture.Capture{}, c); len(got.Outputs) != len(c.Outputs) {
			b.Fatal("lost command")
		}
	}
}
