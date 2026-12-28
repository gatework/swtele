package vendors_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func TestAccessReplay(t *testing.T) {
	t.Parallel()
	const cmd = "show authentication sessions"
	const header = "Interface MAC Address Method Domain Status Session ID\n"
	const row = "Gi1/0/1 0200.0000.0001 dot1x DATA Authz Success 000000000000000000000001\n"
	const voice = "Gi1/0/1 0200.0000.0002 mab VOICE Authc Success 000000000000000000000002\n"
	if !vendors.ReplayCommand("ios", cmd, swtele.DimAccessSessions) {
		t.Fatal("offline decoder missing")
	}
	for _, p := range []vendors.RuntimeProfile{{}, {Extra: true}, {Stored: true}} {
		if slices.Contains(p.ProbeCommands(device.Device{Platform: "ios"}, nil), cmd) || len(p.ProbeCommands(device.Device{Platform: "ios"}, []evidence.Dimension{swtele.DimAccessSessions})) != 0 {
			t.Fatal("unexpected online probe")
		}
	}
	d := telemetryDevice(t, "ios", capture.Output{Command: cmd, Raw: header + row + voice})
	a := d.AccessSessions[swtele.InterfaceKey("Gi1/0/1")]
	if !d.Coverage.Complete(swtele.DimAccessSessions) || a != (swtele.AccessSummary{Dot1XAuthorized: 1, Pending: 1}) {
		t.Fatalf("summary=%+v coverage=%v issues=%v", a, d.Coverage, d.Issues)
	}
	b, err := json.Marshal(d)
	if err != nil || strings.Contains(string(b), "0200.0000") || strings.Contains(string(b), "000000000000000000000001") {
		t.Fatal("unexpected endpoint data")
	}
	for _, raw := range []string{row, header + row + row, header + row + strings.Replace(voice, "0002 ", "0001 ", 1), header + row + strings.Replace(voice, "0002\n", "0001\n", 1), header + row + "invalid", header + strings.Replace(row, "Authz", "Other", 1), header + strings.Replace(row, "Gi1/0/1", "Vlan20", 1)} {
		d := telemetryDevice(t, "ios", capture.Output{Command: cmd, Raw: raw})
		if d.Coverage.Complete(swtele.DimAccessSessions) || len(d.AccessSessions) != 0 {
			t.Fatal("accepted ambiguous session table")
		}
	}
}
