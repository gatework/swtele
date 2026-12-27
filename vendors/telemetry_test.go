package vendors_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func telemetryDevice(t *testing.T, platform string, outputs ...capture.Output) *swtele.Device {
	t.Helper()
	d, err := vendors.Decode(t.Context(), device.Device{Platform: platform}, capture.Capture{Outputs: outputs}, vendors.Options{Location: time.FixedZone("UTC+8", 8*3600)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestClockZoneAndEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ platform, command, body, want string }{
		{"comware", "display clock", "09:02:03 lab Tue 03/03/2026\nTime Zone : lab minus 03:30:00", "2026-03-03T12:32:03Z"},
		{"cisco_ios", "show clock detail", "01:02:03.123 GMT Tue Mar 3 2026\nTime source is NTP", "2026-03-03T01:02:03.123Z"},
		{"nxos", "show clock", "09:02:03 BEIJING Tue Mar 3 2026", "2026-03-03T01:02:03Z"},
		{"hillstone", "show clock", "Current time zone: China\n2026-03-03 09:02:03 Tuesday", "2026-03-03T01:02:03Z"},
		{"panos", "show clock", "Tue Mar 3 09:02:03 CST 2026", "2026-03-03T01:02:03Z"},
		{"alteon", "/info/sys/time", "09:02:03 Tue Mar 3, 2026\nTime zone: No timezone configured (GMT offset +00:00)", "2026-03-03T09:02:03Z"},
	} {
		d := telemetryDevice(t, tc.platform, capture.Output{Command: tc.command, Raw: tc.body})
		got := d.System.Clock
		if !got.OK || got.V.Location() != time.UTC || got.V.Format(time.RFC3339Nano) != tc.want || !d.Coverage.Status(swtele.DimClock).Complete() {
			t.Errorf("%s clock=%v coverage=%v", tc.platform, got, d.Coverage.Status(swtele.DimClock))
		}
	}
	for _, body := range []string{"12:00:00 MYSTERY Tue Mar 3 2026", "25:61:01 GMT Tue Mar 3 2026", "Time source is NTP", "Tue Mar 3 noon"} {
		d := telemetryDevice(t, "nxos", capture.Output{Command: "show clock", Raw: body})
		if d.System.Clock.OK || d.Coverage.Status(swtele.DimClock) != evidence.StatusPartial {
			t.Errorf("unexpected clock %+v", d.System.Clock)
		}
	}
}

func TestNTPSynchronizationEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, command, body string
		state                   swtele.NTPState
		peers                   int
		status                  evidence.Status
	}{
		{"h3c", "display ntp status", "Clock status: synchronized\nClock stratum: 3\nSystem peer: 192.0.2.8", swtele.NTPSynchronized, 0, evidence.StatusComplete},
		{"ios", "show ntp status", "Clock is synchronized, stratum 2, reference is 192.0.2.2", swtele.NTPSynchronized, 0, evidence.StatusComplete},
		{"ios", "show ntp status", "Clock is unsynchronized, stratum 16, no reference clock", swtele.NTPUnsynchronized, 0, evidence.StatusComplete},
		{"panos", "show ntp", "NTP state:\nNTP synched to ntp.example\nNTP server: ntp.example\nreachable: yes\nstatus: synched", swtele.NTPSynchronized, 1, evidence.StatusComplete},
		{"hillstone", "show ntp status", "ntp client is disabled, authentication is disabled", swtele.NTPDisabled, 0, evidence.StatusComplete},
		{"hillstone", "show ntp status", "ntp client is enabled, authentication is disabled\nntp server 192.0.2.1, vrouter lab, last sync: 2026-03-03 11:00:00 (Success)", "", 1, evidence.StatusComplete},
		{"nxos", "show ntp peer-status", "Total peers : 1\nremote local st poll reach delay vrf\n*192.0.2.1 192.0.2.2 2 64 377 0.012lab", "", 1, evidence.StatusComplete},
		{"nxos", "show ntp peer-status", "Total peers : 2\nremote local st poll reach delay vrf\n*192.0.2.1 192.0.2.2 2 64 377 0.012lab", "", 1, evidence.StatusPartial},
		{"h3c", "display ntp-service sessions", "source reference stra reach poll now offset delay disper\n[12345]192.0.2.2 192.0.2.1 2 255 64 4 -1 0.1 0.5\nTotal sessions: 1", "", 1, evidence.StatusComplete},
		{"h3c", "display ntp status", "Clock status: synchronized\nRoot dispersion: 2..1 ms", swtele.NTPSynchronized, 0, evidence.StatusPartial},
		{"h3c", "display ntp status", "Clock status: retaining", "", 0, evidence.StatusPartial},
		{"h3c", "display ntp status", "", "", 0, evidence.StatusPartial},
		{"h3c", "display ntp status", "% Unrecognized command", "", 0, evidence.StatusFailed},
	} {
		d := telemetryDevice(t, tc.platform, capture.Output{Command: tc.command, Raw: tc.body})
		if d.System.NTP.State != tc.state || len(d.System.NTP.Peers) != tc.peers || d.Coverage.Status(swtele.DimNTP) != tc.status {
			t.Errorf("%s/%s state=%s peers=%d coverage=%s", tc.platform, tc.command, d.System.NTP.State, len(d.System.NTP.Peers), d.Coverage.Status(swtele.DimNTP))
		}
	}
}

func TestAlteonNTPUpdateUsesReportedTimezone(t *testing.T) {
	t.Parallel()
	d := telemetryDevice(t, "alteon",
		capture.Output{Command: "/info/sys/time", Raw: "12:30:25 Tue Mar 3, 2026\nTime zone: No timezone configured (GMT offset +00:00)"},
		capture.Output{Command: "/stats/sys/ntp", Raw: "NTP server statistics:\nPrimary Server:\nRequests Sent: 3\nResponses Received: 2\nUpdates: 1\nLast update based on response from primary server.\nLast update time: 12:30:00 Tue Mar 3, 2026"})
	n := d.System.NTP
	if n.State != "" || !n.LastUpdate.OK || n.LastUpdate.V.Hour() != 12 || n.LastUpdateSource != "primary" || len(n.Peers) != 1 || n.Peers[0].Responses.Or(0) != 2 || !d.Coverage.Status(swtele.DimNTP).Complete() {
		t.Fatalf("NTP %+v", n)
	}
}

func TestVRFsSummariesAndExactPrefixesHaveSeparateCoverage(t *testing.T) {
	t.Parallel()
	obs := time.Date(2026, 3, 3, 1, 2, 3, 0, time.UTC)
	d := telemetryDevice(t, "ios", capture.Output{Command: "show vrf", Raw: "Name Default RD Protocols Interfaces\nblue <not set> ipv4,ipv6 Gi0/0"},
		capture.Output{Command: "show ip route summary", Raw: "IP routing table name is default (0x1)\nRoute Source Networks Subnets Replicates Overhead Memory (bytes)\nTotal 11 3 0 123 456"},
		capture.Output{Command: "show ip route 0.0.0.0 0.0.0.0", RecordedAt: obs, Raw: "Routing entry for 0.0.0.0/0, supernet\nKnown via \"static\", distance 1, metric 0\nRouting Descriptor Blocks:\n * 192.0.2.1\nRoute metric is 0, traffic share count is 1"})
	if len(d.L3.VRFs) != 1 || !slices.Equal(d.L3.VRFs[0].Families, []string{"ipv4", "ipv6"}) || len(d.L3.Summaries) != 1 || d.L3.Summaries[0].Subnets.Or(0) != 3 || len(d.L3.Prefixes) != 1 || d.L3.Prefixes[0].Prefix != netip.MustParsePrefix("0.0.0.0/0") || !d.L3.Prefixes[0].Coverage.Complete() || !d.L3.Prefixes[0].ObservedAt.Equal(obs) {
		t.Fatalf("routing %+v", d.L3)
	}
	if len(d.L3.Forwarding)+len(d.L3.Lookups) != 0 || d.Coverage.Status(swtele.DimForwarding) != evidence.StatusNotRequested {
		t.Fatal("prefix or summary populated full routing coverage")
	}
	partial := telemetryDevice(t, "h3c", capture.Output{Command: "display ip routing-table 0.0.0.0 0", Raw: "Summary count : 1\nDestination/Mask Proto Pre Cost NextHop Interface\n192.0.2.0/24 Static 60 0 192.0.2.5 Vlan1"})
	if partial.Coverage.Status(swtele.DimRoutePrefixes) != evidence.StatusPartial || len(partial.L3.Prefixes) != 1 || len(partial.L3.Prefixes[0].Entries) != 0 {
		t.Fatal("unrelated prefix accepted")
	}
	fail := telemetryDevice(t, "nxos", capture.Output{Command: "show ip route summary vrf all", Failure: failure.CodeTimeout})
	if fail.Coverage.Status(swtele.DimRouteSummary) != evidence.StatusFailed || len(fail.L3.Summaries) != 0 {
		t.Fatal("summary timeout produced a summary")
	}
}

func TestComwareVPNInstanceFamiliesAndCounts(t *testing.T) {
	t.Parallel()
	const rows = "Total VPN-Instances configured : 1\nTotal IPv4 VPN-Instances configured : 1\nTotal IPv6 VPN-Instances configured : 0\nVPN-Instance Name RD Address family Create time\nblue 64512:9 IPv4 2026/03/03 09:00:00"
	for _, tc := range []struct {
		body   string
		status evidence.Status
	}{
		{rows, evidence.StatusComplete},
		{strings.Replace(rows, "Total IPv4 VPN-Instances configured : 1", "Total IPv4 VPN-Instances configured : 2", 1), evidence.StatusPartial},
	} {
		d := telemetryDevice(t, "comware", capture.Output{Command: "display ip vpn-instance", Raw: tc.body})
		if len(d.L3.VRFs) != 1 || d.L3.VRFs[0].Distinguisher != "64512:9" || !slices.Equal(d.L3.VRFs[0].Families, []string{"ipv4"}) || d.Coverage.Status(swtele.DimVRFs) != tc.status {
			t.Fatal("incorrect VPN instance or count")
		}
	}
}

func TestWirelessDefaultUsesVerifiedControllerCommands(t *testing.T) {
	t.Parallel()
	ac, sw := vendors.Profile("h3c_wireless", false), vendors.Profile("h3c", false)
	for _, cmd := range []string{"display irf topology", "display link-flap protection", "display ntp status"} {
		if slices.Contains(ac, cmd) || !slices.Contains(sw, cmd) {
			t.Errorf("incorrect switch/controller scope for %q", cmd)
		}
	}
	for _, cmd := range []string{"display irf", "display irf link", "display mad verbose", "display ospf peer", "display ntp-service status"} {
		if !slices.Contains(ac, cmd) {
			t.Errorf("wireless command missing: %q", cmd)
		}
	}
}

func TestNXOSSummaryKeepsBestAndBackupProtocols(t *testing.T) {
	t.Parallel()
	const output = "IP Route Table for VRF \"blue\"\nTotal number of routes: 3\nTotal number of paths: 4\nBest paths per protocol: Backup paths per protocol:\nstatic: 2 ospf-1: 1\nospf-1: 1"
	d := telemetryDevice(t, "nxos", capture.Output{Command: "show ip route summary vrf all", Raw: output})
	if !d.Coverage.Status(swtele.DimRouteSummary).Complete() || len(d.L3.Summaries) != 1 {
		t.Fatal("missing summary")
	}
	protocols := d.L3.Summaries[0].Protocols
	if protocols["static"].BestPaths.Or(0) != 2 || protocols["ospf-1"].BestPaths.Or(0) != 1 || protocols["ospf-1"].BackupPaths.Or(0) != 1 {
		t.Fatalf("wrong per-protocol counts: %+v", protocols)
	}
}

func TestUnzonedClockUsesConfiguredDefault(t *testing.T) {
	t.Parallel()
	c := capture.Capture{Outputs: []capture.Output{{Command: "show clock", Raw: "Tue Mar 3 09:02:03 CST 2026"}}}
	d, err := vendors.Decode(t.Context(), device.Device{Platform: "panos"}, c, vendors.Options{})
	if err != nil || !d.System.Clock.OK || d.System.Clock.V.Hour() != 1 {
		t.Fatal("missing UTC+8 default for device-local time")
	}
}
