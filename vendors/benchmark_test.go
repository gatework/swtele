package vendors_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func BenchmarkDecode(b *testing.B) {
	for _, tc := range []struct {
		name, cmd string
		rows      int
	}{
		{"Small", "display interface", 1},
		{"Interfaces", "display interface", 256},
		{"FDB", "display mac-address", 4096},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var body strings.Builder
			if tc.name == "FDB" {
				body.WriteString("MAC Address VLAN ID State Port\n")
			}
			for i := range tc.rows {
				if tc.name == "FDB" {
					fmt.Fprintf(&body, "0001-0000-%04x 10 Learned GE1/0/%d\n", i, i%48+1)
				} else {
					fmt.Fprintf(&body, "GigabitEthernet1/0/%d\nCurrent state: UP\nLine protocol state: UP\nDescription: uplink\n", i+1)
				}
			}
			c := capture.Capture{Outputs: []capture.Output{out("<test>", tc.cmd, body.String())}}
			b.ReportAllocs()
			for b.Loop() {
				d, err := vendors.Decode(b.Context(), device.Device{Platform: "h3c"}, c, vendors.Options{})
				if err != nil || len(d.Issues) != 0 || d.Interfaces.Len()+len(d.L2.MACs) != tc.rows {
					b.Fatal("invalid benchmark result", err)
				}
			}
		})
	}
}

func BenchmarkInterfaceKey(b *testing.B) {
	for _, size := range []int{48, 65536} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			names := make([]string, size)
			for i := range names {
				names[i] = "GigabitEthernet1/0/" + strconv.Itoa(i+1)
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				swtele.InterfaceKey(names[i])
				i = (i + 1) % size
			}
		})
	}
}
