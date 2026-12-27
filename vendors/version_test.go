package vendors_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele/vendors"
)

func TestRunningVersion(t *testing.T) {
	t.Parallel()
	const dim evidence.Dimension = "version"
	at := time.Date(2026, 1, 1, 6, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		platform, cmd, body, version string
		up                           time.Duration
	}{
		{"h3c_wireless", "display version", "H3C Comware Software, Version 7.1, Release R1\nH3C WX-TEST uptime is 1 day 2 hours\nSlot 1:\nUptime is 3 minutes", "7.1 R1", 26 * time.Hour},
		{"cisco_xe", "show version", "Cisco IOS XE Software, Version 17.09.04a\nCisco IOS Software, Test Software, Version 17.9.1, RELEASE SOFTWARE\nleaf uptime is 2 hours", "17.09.04a", 2 * time.Hour},
		{"nxos", "show version", "NXOS: version 10.4(1)\nKernel uptime is 0 day(s), 2 hour(s), 1 minute(s), 3 second(s)", "10.4(1)", 2*time.Hour + time.Minute + 3*time.Second},
		{"hillstone", "show version", "Hillstone Networks StoneOS software, Version 5.5\nBoot file is image-test.bin\nUptime is 0 seconds", "5.5", 0},
		{"panos", "show system info", "hostname: lab\nmodel: PA-TEST\nsw-version: 11.1.2-h1\napp-version: 999-1\nuptime: 1 days, 02:03:04", "11.1.2-h1", 26*time.Hour + 3*time.Minute + 4*time.Second},
		{"alteon", "/info/sys/general", "Software Version 34.0\nSwitch is up 2 hours and 1 second.", "34.0", 2*time.Hour + time.Second},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			for _, extra := range []bool{false, true} {
				all := vendors.Profile(tc.platform, extra)
				if got := vendors.CommandsFor(tc.platform, []evidence.Dimension{dim}, extra); !slices.Equal(got, []string{tc.cmd}) || slices.Index(all, tc.cmd) < 0 || slices.Contains(all[slices.Index(all, tc.cmd)+1:], tc.cmd) {
					t.Errorf("version probe = %v, full profile %v", got, all)
				}
			}
			for _, variant := range []struct {
				extra  string
				status evidence.Status
			}{{"", evidence.StatusComplete}, {"\nUnexpected lab syntax", evidence.StatusPartial}} {
				c := capture.Capture{Outputs: []capture.Output{{Command: tc.cmd, Raw: tc.body + variant.extra, RecordedAt: at}}}
				d, err := vendors.Decode(t.Context(), device.Device{Platform: tc.platform}, c, vendors.Options{})
				if err != nil {
					t.Fatal(err)
				}
				if up, ok := d.System.Uptime.Get(); !ok || up != tc.up || d.System.Version != tc.version || d.Coverage.Status(dim) != variant.status || !d.CollectedAt(dim).Equal(at) {
					t.Errorf("version=%q uptime=%v/%t coverage=%s timestamp=%v", d.System.Version, up, ok, d.Coverage.Status(dim), d.CollectedAt(dim))
				}
			}
		})
	}
}

func TestMissingVersionFacts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, cmd, body, version string
		uptime                       bool
		status                       evidence.Status
	}{
		{"cisco_ios", "show version", "leaf uptime is 3 hours\nROM: Bootstrap Software, Version 7.1", "", true, evidence.StatusPartial},
		{"hillstone", "show version", "Boot file is example.img", "", false, evidence.StatusFailed},
		{"hillstone", "show version", "Boot image: StoneOS software, Version 9.9\nUptime is 1 day", "", true, evidence.StatusPartial},
		{"h3c", "display version", "Boot image version: H3C Comware Software, Version 7.1, Release BOOT\nH3C SW-TEST uptime is 1 day", "", true, evidence.StatusPartial},
		{"h3c", "display version", "H3C Comware Software, Version N/A, Release N/A\nH3C SW-TEST uptime is 0 seconds", "", true, evidence.StatusPartial},
		{"h3c", "display version", "H3C Comware Software, Version 7.1\nSlot1 uptime is 1 day", "7.1", false, evidence.StatusPartial},
		{"h3c", "display version", "H3C Comware Software, Version 7.1\nH3C SW-TEST uptime is 1 day\nUnexpected: Comware Software, Version 9.9", "7.1", true, evidence.StatusPartial},
		{"panos", "show system info", "model: N/A\nhostname: -", "", false, evidence.StatusFailed},
		{"panos", "show system info", "sw-version: 11.1\nuptime: N/A", "11.1", false, evidence.StatusPartial},
		{"panos", "show system info", "Invalid syntax.\nsw-version: 11.1", "", false, evidence.StatusFailed},
		{"radware", "/info/sys/general", "Invalid command\nSoftware Version 34.0", "", false, evidence.StatusFailed},
	} {
		d, err := vendors.Decode(t.Context(), device.Device{Platform: tc.platform}, capture.Capture{Outputs: []capture.Output{{Command: tc.cmd, Raw: tc.body}}}, vendors.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if d.RunningVersion() != tc.version || d.System.Uptime.OK != tc.uptime || d.Coverage.Status("version") != tc.status {
			t.Errorf("%s coverage=%v running=%q uptime=%v", tc.platform, d.Coverage.Status("version"), d.RunningVersion(), d.System.Uptime)
		}
	}
}
