package vendors_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

const (
	iosSync        = "Clock is synchronized, stratum 2, reference is 192.0.2.2"
	iosUnsync      = "Clock is unsynchronized, stratum 16, no reference clock"
	iosAssociation = "address ref clock st when poll reach delay offset disp\n"
	h3cSync        = "Clock status: synchronized\nClock stratum: 3\nSystem peer: 192.0.2.2"
	h3cSessions    = "source reference stra reach poll now offset delay disper\n"
	alteonStats    = "NTP server statistics:\nPrimary Server:\nRequests Sent: 3\nResponses Received: 2\nUpdates: 1\n"
	nxPeers        = "remote local st poll reach delay vrf\n"
)

func TestNTPAmbiguity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, platform, cmd, raw string }{
		{"IOS mixed", "ios", "show ntp status", iosSync + "\n" + iosUnsync},
		{"IOS reversed", "ios", "show ntp status", iosUnsync + "\n" + iosSync},
		{"IOS repeated", "ios", "show ntp status", iosSync + "\n" + iosSync},
		{"IOS maximum stratum", "ios", "show ntp status", "Clock is synchronized, stratum 16, reference is 192.0.2.2"},
		{"IOS zero stratum", "ios", "show ntp status", "Clock is synchronized, stratum 0, reference is 192.0.2.2"},
		{"IOS pending", "ios", "show ntp status", "Clock is synchronized, stratum 3, reference is .INIT."},
		{"IOS repeated offset", "ios", "show ntp status", iosSync + strings.Repeat("\nclock offset is 1 msec, root delay is 2 msec", 2)},
		{"IOS bad marker", "ios", "show ntp associations", iosAssociation + "**192.0.2.2 192.0.2.1 1 4 64 377 0.2 -1.3 0.4"},
		{"IOS duplicate table", "ios", "show ntp associations", iosAssociation + iosAssociation},
		{"IOS two selected", "ios", "show ntp associations", iosAssociation + "*~192.0.2.2 192.0.2.1 1 4 64 377 0.2 -1.3 0.4\n*~192.0.2.3 192.0.2.1 1 4 64 377 0.2 -1.3 0.4"},
		{"Comware duplicate verdict", "h3c", "display ntp status", h3cSync + "\nClock status: unsynchronized"},
		{"Comware duplicate stratum", "h3c", "display ntp status", h3cSync + "\nClock stratum: 15"},
		{"Comware duplicate peer", "h3c", "display ntp status", h3cSync + "\nSystem peer: 192.0.2.3"},
		{"Comware unspecified", "h3c", "display ntp status", "Clock status: synchronized\nSystem peer: 0.0.0.0"},
		{"Comware bad marker", "h3c", "display ntp-service sessions", h3cSessions + "[33]192.0.2.2 192.0.2.1 2 255 64 4 -1 0.1 0.5\nTotal sessions: 1"},
		{"Comware invalid stratum", "h3c", "display ntp status", "Clock status: synchronized\nClock stratum: 17"},
		{"Comware duplicate offset", "h3c", "display ntp status", h3cSync + "\nClock offset: 0 ms\nClock offset: -1 ms"},
		{"Comware two selected", "h3c", "display ntp-service sessions", h3cSessions + "[12345]192.0.2.2 192.0.2.1 2 255 64 4 -1 0.1 0.5\n[345]192.0.2.3 192.0.2.1 2 255 64 4 -1 0.1 0.5\nTotal sessions: 2"},
		{"NXOS bad marker", "nxos", "show ntp peer-status", nxPeers + "**192.0.2.2 192.0.2.1 2 64 377 0.012 lab\nTotal peers: 1"},
		{"NXOS duplicate total", "nxos", "show ntp peer-status", nxPeers + "Total peers: 0\nTotal peers: 0"},
		{"NXOS selected stratum 16", "nxos", "show ntp peer-status", nxPeers + "*192.0.2.2 192.0.2.1 16 64 377 0.012 lab\nTotal peers: 1"},
		{"NXOS two selected", "nxos", "show ntp peer-status", nxPeers + "*192.0.2.2 192.0.2.1 2 64 377 0.012 lab\n*192.0.2.3 192.0.2.1 2 64 377 0.012 lab\nTotal peers: 2"},
		{"NXOS duplicate address", "nxos", "show ntp peer-status", nxPeers + "*192.0.2.2 192.0.2.1 2 64 377 0.012 lab\n=192.0.2.2 192.0.2.1 2 64 0 0.012 lab\nTotal peers: 2"},
		{"NXOS unreachable", "nxos", "show ntp peer-status", nxPeers + "*192.0.2.2 192.0.2.1 2 64 0 0.012 lab\nTotal peers: 1"},
		{"PAN unreachable reference", "panos", "show ntp", "NTP state:\nNTP synched to ntp.example\nNTP server: NTP.EXAMPLE\nreachable: no"},
		{"PAN unavailable reference", "panos", "show ntp", "NTP state:\nNTP synched to ntp.example\nNTP server: ntp.example\nstatus: unavailable"},
		{"PAN mixed", "panos", "show ntp", "NTP state:\nNTP synched to ntp.example\nNTP not synched"},
		{"PAN duplicate peer status", "panos", "show ntp", "NTP state:\nNTP synched to ntp.example\nNTP server: ntp.example\nstatus: synched\nstatus: unavailable"},
		{"Alteon mixed update sources", "alteon", "/stats/sys/ntp", alteonStats + "Last update based on response from primary server.\nLast update based on response from secondary server."},
		{"Alteon duplicate updates", "alteon", "/stats/sys/ntp", alteonStats + "Updates: 3"},
		{"Alteon duplicate roles", "alteon", "/stats/sys/ntp", alteonStats + "Primary Server:\nRequests Sent: 2\nResponses Received: 1\nUpdates: 0"},
		{"Hillstone mixed", "hillstone", "show ntp status", "ntp client is disabled, authentication is disabled\nntp client is enabled, authentication is enabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := telemetryDevice(t, tc.platform, capture.Output{Command: tc.cmd, Raw: tc.raw})
			if n := d.System.NTP; d.Coverage.Status(swtele.DimNTP) != evidence.StatusPartial || n.State != "" || n.Reference != "" || n.Stratum.OK || n.OffsetMS.OK || n.LastUpdateSource != "" || len(n.Peers) != 0 || len(d.Issues) == 0 {
				t.Fatalf("ambiguous NTP evidence produced %q with coverage %v", n.State, d.Coverage.Status(swtele.DimNTP))
			}
		})
	}
}

func TestNTPReferenceDisagreesWithSelection(t *testing.T) {
	t.Parallel()
	sync := capture.Output{Command: "show ntp status", Raw: iosSync}
	peers := capture.Output{Command: "show ntp associations", Raw: iosAssociation + "*~192.0.2.3 192.0.2.1 1 4 64 377 0.2 0.1 0.4"}
	clock := capture.Output{Command: "show clock detail", Raw: "01:02:03.123 GMT Tue Mar 3 2026\nTime source is NTP"}
	for _, outputs := range [][]capture.Output{{sync, peers, clock}, {clock, peers, sync}} {
		d := telemetryDevice(t, "ios", outputs...)
		if d.System.NTP.State != "" || d.Coverage.Status(swtele.DimNTP) != evidence.StatusPartial || !d.Coverage.Complete(swtele.DimClock) {
			t.Fatal("conflicting association was trusted or affected the clock dimension")
		}
	}
}

func TestNTPOffsetEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, platform, command, body string
		want                          swtele.Opt[float64]
		partial                       bool
	}{
		{"IOS signed", "ios", "show ntp status", iosSync + "\nclock offset is -0.125 msec, root delay is 12.3 msec", swtele.Some(-0.125), false},
		{"IOS zero", "ios", "show ntp status", iosSync + "\nclock offset is 0 msec, root delay is 12.3 msec", swtele.Some(0.0), false},
		{"Comware signed", "h3c", "display ntp status", h3cSync + "\nClock offset: +0.25 ms", swtele.Some(0.25), false},
		{"IOS absent", "ios", "show ntp status", iosSync, swtele.Opt[float64]{}, false},
		{"IOS association only", "ios", "show ntp associations", iosAssociation + "*~192.0.2.2 192.0.2.1 1 4 64 377 0.2 -1.3 0.4", swtele.Opt[float64]{}, false},
		{"Comware session only", "h3c", "display ntp-service sessions", h3cSessions + "[12345]192.0.2.2 192.0.2.1 2 255 64 4 -1 0.1 0.5\nTotal sessions: 1", swtele.Opt[float64]{}, false},
		{"Comware unexpected unit", "h3c", "display ntp status", h3cSync + "\nClock offset: 0.25 seconds", swtele.Opt[float64]{}, true},
		{"Comware overflow", "h3c", "display ntp status", h3cSync + "\nClock offset: " + strings.Repeat("9", 400) + " ms", swtele.Opt[float64]{}, true},
		{"IOS overflow", "ios", "show ntp status", iosSync + "\nclock offset is " + strings.Repeat("9", 400) + " msec, root delay is 12.3 msec", swtele.Opt[float64]{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := telemetryDevice(t, tc.platform, capture.Output{Command: tc.command, Raw: tc.body})
			if d.System.NTP.OffsetMS != tc.want || d.Coverage.Complete(swtele.DimNTP) == tc.partial {
				t.Errorf("unexpected system offset %+v, coverage %v", d.System.NTP.OffsetMS, d.Coverage.Status(swtele.DimNTP))
			}
			data, err := json.Marshal(d.System.NTP)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), `"offset_ms"`) != tc.want.OK {
				t.Fatal("offset omitted or zero fabricated")
			}
		})
	}
}

func TestNTPStatusAndPeersKeepSeparateOffsets(t *testing.T) {
	t.Parallel()
	d := telemetryDevice(t, "ios",
		capture.Output{Command: "show ntp associations", Raw: iosAssociation + "*~2001:db8::1 192.0.2.1 1 4 64 377 0.2 -1.3 0.4\n+~192.0.2.3 192.0.2.1 2 4 64 377 0.3 -0.8 0.4"},
		capture.Output{Command: "show ntp status", Raw: "Clock is synchronized, stratum 2, reference is 2001:db8:0:0::1\nclock offset is -0.125 msec, root delay is 12.3 msec"})
	n := d.System.NTP
	if !d.Coverage.Complete(swtele.DimNTP) || n.State != swtele.NTPSynchronized || n.OffsetMS != swtele.Some(-0.125) || len(n.Peers) != 2 {
		t.Fatalf("status and association evidence not reconciled: %+v", n)
	}
}
