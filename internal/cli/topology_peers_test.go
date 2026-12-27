package cli_test

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
)

func TestRuntimePortAndTopologyPeerEvidence(t *testing.T) {
	t.Parallel()
	home, dir := t.TempDir(), t.TempDir()
	writeEnvironment(t, home, "devices:\n"+
		"  - {id: a, name: leaf, platform: h3c, mgmt: 192.0.2.1}\n"+
		"  - {id: b, name: core, platform: h3c, mgmt: 192.0.2.2}\n")
	at := time.Now().UTC().Add(-time.Minute)
	add := func(addr, name, other string) {
		t.Helper()
		c := capture.Capture{Host: netip.MustParseAddr(addr), Prompt: "<" + name + ">", Outputs: []capture.Output{
			{Command: "display interface", Raw: "GigabitEthernet1/0/1\nCurrent state: UP\nLine protocol state: UP\n Input: 7 input errors, 0 runts, 1 giants, 0 throttles\n  5 CRC, 0 frame, - overruns, 0 aborts\n", RecordedAt: at},
			{Command: "display mac-address", Raw: "MAC Address      VLAN ID    State            Port/Nickname            Aging\n0200-0000-0001   10         Learned          GE1/0/1                  Y\n", RecordedAt: at},
			{Command: "display lldp neighbor-information list", Raw: "Local Interface Chassis ID      Port ID\nGE1/0/1         peer            GE1/0/1\n", RecordedAt: at},
			{Command: "display lldp neighbor-information verbose", Raw: "LLDP neighbor-information of port 1[GE1/0/1]:\nLLDP agent nearest-bridge:\n LLDP neighbor index : 1\n System name : " + other + "\n Port ID : GE1/0/1\n", RecordedAt: at},
		}}
		writeRuntimeFixture(t, home, dir, c)
	}
	check := func(state string, receipts int, args ...string) {
		t.Helper()
		doc := runDocument(t, home, 1, append([]string{"topology", "leaf", "--offline"}, args...)...)
		var links []struct{ State string }
		if err := json.Unmarshal(doc.Result, &links); err != nil || len(links) != 1 || links[0].State != state ||
			len(doc.Freshness.Devices) != receipts || doc.Freshness.Devices[0].Device.ID != "a" {
			t.Fatalf("%v: links=%v receipts=%d, err=%v", args, links, len(doc.Freshness.Devices), err)
		}
		if receipts == 2 {
			peer := doc.Freshness.Devices[1]
			if peer.Device.ID != "b" || peer.Attempt != nil || state == "confirmed" && peer.Receipt.Source != cache.SourceStored {
				t.Fatalf("unexpected cached peer evidence: %+v", peer)
			}
		}
	}
	add("192.0.2.1", "leaf", "core")
	// The incomplete set itself must not update the active cache.
	runDocument(t, home, 0, "cache", "import", dir, "--select", "id=a")
	importSnapshot(t, home, dir, "b")
	check("unobserved", 2)
	add("192.0.2.2", "core", "leaf")
	importSnapshot(t, home, dir, "")
	check("confirmed", 2)
	check("unobserved", 1, "--exclude", "id=b")
	check("unobserved", 1, "--select", "id=a")
	for _, command := range []string{"port", "errors"} {
		doc := runDocument(t, home, 1, command, "--select", "id=a", "--offline", "--role", "infra")
		var rows []struct {
			Mgmt, Role string
			Peer       struct{ Mgmt string }
			MACs, CRC  int
		}
		if err := json.Unmarshal(doc.Result, &rows); err != nil || len(rows) != 1 || rows[0].Mgmt != "192.0.2.1" ||
			rows[0].Role != "infra" || rows[0].Peer.Mgmt != "192.0.2.2" || rows[0].MACs != 1 || rows[0].CRC != 5 {
			t.Fatalf("%s missing selected port evidence: %+v, %v", command, rows, err)
		}
	}

}
