package vendors_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/swtele"
)

func TestCounterClear(t *testing.T) {
	t.Parallel()
	const start = "GigabitEthernet1/0/1 is up, line protocol is up\n  1 packets input, 50 bytes, 0 no buffer\n  4 input errors, 3 CRC, 0 frame, 0 overrun, 0 ignored\n  "
	const marker = `Last clearing of "show interface" counters `
	for _, tc := range []struct {
		raw             string
		complete, never bool
		age             swtele.Opt[time.Duration]
	}{
		{marker + "never", true, true, swtele.Opt[time.Duration]{}},
		{marker + "00:00:00", true, false, swtele.Some(time.Duration(0))},
		{marker + "00:01:02", true, false, swtele.Some(62 * time.Second)},
		{"Last clearing of counters: 1d02:03:04", true, false, swtele.Some(26*time.Hour + 3*time.Minute + 4*time.Second)},
		{marker + "00:99:01", false, false, swtele.Opt[time.Duration]{}},
		{marker + "never\n  " + marker + "00:00:10", false, false, swtele.Opt[time.Duration]{}},
	} {
		d := telemetryDevice(t, "ios", capture.Output{Command: "show interfaces", Raw: start + tc.raw})
		c := d.Interfaces.Get("Gi1/0/1").Counters
		if !d.Coverage.Complete(swtele.DimInterfaces) || d.Coverage.Complete(swtele.DimCounters) != tc.complete ||
			tc.complete && (c.SinceClear != tc.age || c.NeverCleared != tc.never) {
			t.Fatalf("clearing %q coverage=%v counters=%+v", tc.raw, d.Coverage, c)
		}
	}
}
