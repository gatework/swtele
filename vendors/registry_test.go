package vendors_test

import (
	"encoding/json"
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

func TestHostnameUsesOnlyTheDeviceInThePrompt(t *testing.T) {
	t.Parallel()
	for prompt, want := range map[string]string{
		"<leaf>": "leaf", "[leaf]": "leaf", "leaf(config)#": "leaf", "admin@leaf>": "leaf",
		">> Port 1 Statistics#": "", "session banner #": "",
	} {
		if got := vendors.Hostname(prompt); got != want {
			t.Errorf("Hostname(%q) = %q, want %q", prompt, got, want)
		}
	}
}

func TestCommandsFor(t *testing.T) {
	t.Parallel()
	if !vendors.HasProfile("h3c") || vendors.HasProfile("fortinet") {
		t.Fatal("online profile membership changed")
	}
	got := vendors.CommandsFor("h3c", []evidence.Dimension{swtele.DimOptics}, false)
	if len(got) != 1 || got[0] != "display transceiver diagnosis interface" {
		t.Errorf("optics commands %v", got)
	}
	if all := vendors.CommandsFor("h3c", nil, false); len(all) != len(vendors.Profile("h3c", false)) {
		t.Errorf("no dims means the whole profile")
	}
	nb := vendors.CommandsFor("cisco_nxos", []evidence.Dimension{swtele.DimNeighbors}, false)
	if len(nb) == 0 {
		t.Error("nxos neighbors commands")
	}
	for _, c := range nb {
		if !slices.Contains(vendors.Profile("cisco_nxos", false), c) {
			t.Errorf("%q is not in the profile", c)
		}
	}
	if vendors.CommandsFor("fortinet", nil, false) != nil {
		t.Error("unsupported platform")
	}
}

func TestAccountEveryOutput(t *testing.T) {
	t.Parallel()
	const prefix = "show lacp aggregate"
	c := capture.Capture{Outputs: []capture.Output{
		{Command: prefix + "1", Raw: "new layout"},
		{Command: "show version", Raw: "StoneOS software, Version 5.0"},
		{Command: "show version", Raw: "StoneOS software, Version 6.0\nUptime is 0 seconds"},
		{Command: "unexpected input", Raw: "% Invalid input"},
		{Command: "another unexpected command", Raw: "apparently valid data"},
	}}
	var reports []vendors.OutputReport
	d, err := vendors.Decode(t.Context(), device.Device{Platform: vendors.Hillstone}, c, vendors.Options{
		OnOutput: func(r vendors.OutputReport) { reports = append(reports, r) },
	})
	if err != nil || len(reports) != len(c.Outputs) {
		t.Fatalf("outputs=%d err=%v", len(reports), err)
	}
	seen := map[string]int{}
	indices := make([]bool, len(c.Outputs))
	var unknown, rejected int
	for _, r := range reports {
		if r.Index < 0 || r.Index >= len(indices) || indices[r.Index] {
			t.Fatalf("invalid or repeated capture index %d", r.Index)
		}
		indices[r.Index] = true
		if r.Family != "" && !strings.HasPrefix(c.Outputs[r.Index].Command, r.Family) {
			t.Fatalf("wrong family %q at index %d", r.Family, r.Index)
		}
		seen[r.Family]++
		if r.Family == prefix && r.Unparsed != 1 {
			t.Errorf("unparsed prefix result %+v", r)
		}
		if r.Family == "" {
			unknown += r.Issues["unknown_command"]
			if r.Status == evidence.StatusFailed && r.Failure == failure.CodeRejected {
				rejected += r.Issues["command_rejected"]
			}
		}
	}
	if d.System.Version != "6.0" || unknown != 1 || rejected != 1 || seen[""] != 2 || seen[prefix] != 1 || seen["show version"] != 2 || len(d.Issues) != 1 {
		t.Errorf("families=%v model issues=%d", seen, len(d.Issues))
	}
}

func TestCommandBodyCoverage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, command, body string
		failure                 failure.Code
		want                    evidence.Status
		empty                   bool
	}{
		{vendors.Comware, "display arp all", "", "", evidence.StatusPartial, true},
		{vendors.NXOS, "show version", "  ", "", evidence.StatusFailed, true},
		{vendors.IOS, "show logging", "", "", evidence.StatusPartial, true},
		{vendors.IOS, "show logging | include ", "", "", evidence.StatusPartial, true},
		{vendors.IOS, "show logging | include -[0-3]-", "", "", evidence.StatusComplete, false},
		{vendors.PANOS, "show lacp aggregate-ethernet all", "", "", evidence.StatusComplete, false},
		{vendors.PANOS, "show routing protocol bgp summary", "", "", evidence.StatusComplete, false},
		{vendors.IOS, "show lldp neighbors detail", "Total entries displayed: 0", "", evidence.StatusComplete, false},
		{vendors.Comware, "display lldp neighbor-information list", "Local Interface  Chassis ID       Port ID  System Name", "", evidence.StatusComplete, false},
		{vendors.PANOS, "show routing protocol bgp summary", "", failure.CodeTimeout, evidence.StatusFailed, false},
		{vendors.IOS, "show logging | include -[0-3]-", "% Invalid input", "", evidence.StatusFailed, false},
		{vendors.Comware, "display arp all", "", failure.CodeRejected, evidence.StatusFailed, false},
	} {
		o := out("switch#", tc.command, tc.body+"\n")
		o.Failure = tc.failure
		var reports []vendors.OutputReport
		d, err := vendors.Decode(t.Context(), device.Device{Platform: tc.platform}, capture.Capture{Outputs: []capture.Output{o}}, vendors.Options{
			OnOutput: func(r vendors.OutputReport) { reports = append(reports, r) },
		})
		if err != nil || len(reports) != 1 {
			t.Fatalf("%s: reports=%d error=%v", tc.command, len(reports), err)
		}
		r := reports[0]
		if r.Index != 0 || r.Status != tc.want || r.Unparsed != 0 || (r.Issues["empty_body"] == 1) != tc.empty {
			t.Errorf("%s: %+v", tc.command, r)
		}
		if strings.HasPrefix(tc.command, "show logging") && r.Family != "show logging" {
			t.Errorf("logging report lost its public command family: %q", r.Family)
		}
		if tc.failure != "" && r.Failure != tc.failure || tc.body == "% Invalid input" && r.Failure != failure.CodeRejected {
			t.Errorf("%s: lost refusal or transport failure: %+v", tc.command, r)
		}
		if tc.command == "show version" && (r.Failure != failure.CodeIncomplete || r.Issues["missing_version"] != 1) {
			t.Errorf("required version fact: %+v", r)
		}
		for _, dim := range d.Coverage.Dimensions() {
			if got := d.Coverage.Status(dim); got != tc.want {
				t.Errorf("%s %s coverage=%s want %s", tc.command, dim, got, tc.want)
			}
		}
	}
}

func TestLastRepeatedAnswerOwnsVersion(t *testing.T) {
	t.Parallel()
	const cmd = "show version"
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	good := capture.Output{Command: cmd, Raw: "StoneOS software, Version 6.0\nUptime is 0 seconds"}
	refused := capture.Output{Command: cmd, Failure: failure.CodeRejected}
	for _, tc := range []struct {
		outs    []capture.Output
		status  []evidence.Status
		version string
	}{
		{[]capture.Output{good, refused}, []evidence.Status{evidence.StatusComplete, evidence.StatusFailed}, ""},
		{[]capture.Output{refused, good}, []evidence.Status{evidence.StatusFailed, evidence.StatusComplete}, "6.0"},
	} {
		for i := range tc.outs {
			tc.outs[i].RecordedAt = at.Add(time.Duration(i) * time.Hour)
		}
		var reports []vendors.OutputReport
		for _, opts := range []vendors.Options{{}, {OnOutput: func(r vendors.OutputReport) { reports = append(reports, r) }}} {
			d, err := vendors.Decode(t.Context(), device.Device{Platform: vendors.Hillstone}, capture.Capture{Outputs: tc.outs}, opts)
			if err != nil {
				t.Fatal(err)
			}
			if d.System.Version != tc.version || d.Coverage.Status(swtele.DimSystem) != tc.status[1] || !d.CollectedAt(swtele.DimSystem).Equal(tc.outs[1].RecordedAt) {
				t.Fatalf("last answer: version=%q, coverage=%s collected=%s", d.System.Version, d.Coverage.Status(swtele.DimSystem), d.CollectedAt(swtele.DimSystem))
			}
		}
		if len(reports) != 2 {
			t.Fatal(reports)
		}
		for i, r := range reports {
			if r.Index != i || r.Status != tc.status[i] {
				t.Fatalf("duplicate report %d: %+v", i, r)
			}
		}
	}
}

func TestVersionEvidence(t *testing.T) {
	t.Parallel()
	const garbage = "unrecognized syntactically unrelated input"
	for _, tc := range []struct {
		platform, command, body, version, model, serial, hostname string
	}{
		{vendors.Comware, "display version", "H3C Comware Software, Version 7.1", "7.1", "", "", ""},
		{vendors.Comware, "display version", "H3C Comware Software, Version 7.1.070, Release 6126P20\nSW-TEST uptime is 2 days", "7.1.070 6126P20", "SW-TEST", "", ""},
		{vendors.NXOS, "show version", "  NXOS: version 10.4(1) [build]\n  cisco Nexus9000 TEST (Supervisor)\nDevice name: leaf\nProcessor Board ID TEST01\nKernel uptime is 2 days", "10.4(1)", "Nexus9000 TEST", "TEST01", "leaf"},
		{vendors.Hillstone, "show version", "StoneOS software, Version 5.5", "5.5", "", "", ""},
		{vendors.Hillstone, "show version", "Boot file is test.img\nBuilt by builder 2025/10/30 15:00\nStoneOS software, Version 5.5\nProduct name: SG-TEST S/N: TEST01\nUptime is 2 days", "5.5", "SG-TEST", "TEST01", ""},
		{vendors.IOS, "show version", "Cisco IOS Software, Version 15.2(4), RELEASE SOFTWARE\nleaf uptime is 2 days\ncisco SW-TEST (MIPS) processor\nProcessor board ID TEST01", "15.2(4)", "SW-TEST", "TEST01", "leaf"},
	} {
		t.Run(tc.platform+"/"+tc.version, func(t *testing.T) {
			t.Parallel()
			dims := []evidence.Dimension{swtele.DimSystem}
			if !slices.Contains(vendors.CommandsFor(tc.platform, dims, false), tc.command) ||
				!slices.Contains(vendors.CommandsFor(tc.platform, dims, true), tc.command) {
				t.Errorf("%s should feed system by default", tc.command)
			}
			baseline := evidence.StatusComplete
			if !strings.Contains(strings.ToLower(tc.body), "uptime is") {
				baseline = evidence.StatusPartial
			}
			for _, sample := range []struct {
				body string
				want evidence.Status
			}{
				{tc.body, baseline},
				{tc.body + "\n" + garbage, evidence.StatusPartial},
				{garbage, evidence.StatusFailed},
				{" \n\t", evidence.StatusFailed},
			} {
				c := capture.Capture{Outputs: []capture.Output{{Command: tc.command, Raw: sample.body}}}
				d, err := vendors.Decode(t.Context(), device.Device{Platform: tc.platform}, c, vendors.Options{})
				if err != nil {
					t.Fatal(err)
				}
				if got := d.Coverage.Status(swtele.DimSystem); got != sample.want {
					t.Errorf("status %s, want %s", got, sample.want)
				}
				s := d.System
				if tc.platform == vendors.Comware && strings.Contains(sample.body, "H3C Comware Software, Version 7.1.070, Release") && d.Identity.Vendor != "H3C" {
					t.Errorf("missing vendor from version banner: %q", d.Identity.Vendor)
				}
				if sample.want == evidence.StatusFailed {
					if s.Version != "" {
						t.Errorf("unexpected version %q", s.Version)
					}
				} else if s.Version != tc.version || s.Model != tc.model || s.Serial != tc.serial || s.Hostname != tc.hostname ||
					(tc.model != "" && s.Uptime.Or(0) != 48*time.Hour) {
					t.Errorf("unexpected system facts %+v", s)
				}
			}
		})
	}
}

func TestLLDPAndCDPExposeDrift(t *testing.T) {
	t.Parallel()
	const bad = "Unknown TLV: value"
	for _, tc := range []struct{ platform, command, body string }{
		{vendors.Comware, "display lldp neighbor-information list", "Local Interface  Chassis ID       Port ID  System Name\nGE1/0/1          chassis          eth0     switch"},
		{vendors.Comware, "display lldp neighbor-information verbose", "LLDP neighbor-information of port 1[GigabitEthernet1/0/1]:\nLLDP agent nearest-bridge:\n Chassis ID: n1"},
		{vendors.NXOS, "show lldp neighbors detail", "Chassis id: n1\nLocal Port id: Eth1/1"},
		{vendors.IOS, "show lldp neighbors detail", "----------\nLocal Intf: Gi1/1\nChassis id: n1"},
		{vendors.PANOS, "show lldp neighbors all", "Local information:\nLocal Interface: ethernet1/1\nNeighbor information:\nChassis id: n1"},
		{vendors.NXOS, "show cdp neighbors detail", "Device ID: peer\nInterface: Eth1/1, Port ID (outgoing port): Eth1/2"},
		{vendors.IOS, "show cdp neighbors detail", "Device ID: peer\nInterface: Gi1/1, Port ID (outgoing port): Gi1/2"},
	} {
		t.Run(tc.platform+" "+tc.command, func(t *testing.T) {
			t.Parallel()
			for _, drift := range []bool{false, true} {
				body := tc.body
				if drift {
					body += "\n " + bad
				}
				o := capture.Output{Command: tc.command, Raw: body}
				c := capture.Capture{Outputs: []capture.Output{o}}
				d, err := vendors.Decode(t.Context(), device.Device{Platform: tc.platform}, c, vendors.Options{})
				if err != nil {
					t.Fatal(err)
				}
				want := evidence.StatusComplete
				if drift || tc.command == "display lldp neighbor-information list" {
					want = evidence.StatusPartial
				}
				if got := d.Coverage.Status(swtele.DimNeighbors); got != want {
					t.Fatalf("drift=%t got=%s want=%s", drift, got, want)
				}
			}
		})
	}
}

func TestNeighborTotals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ platform, command, text string }{
		{vendors.NXOS, "show cdp neighbors detail", "Total cdp entries displayed: 1"},
		{vendors.IOS, "show lldp neighbors detail", "Total entries displayed: 1"},
		{vendors.Hillstone, "show lldp neighbor-information", "Total lldp neighbor number: 1."},
	} {
		c := capture.Capture{Outputs: []capture.Output{{Command: tc.command, Raw: tc.text}}}
		d, err := vendors.Decode(t.Context(), device.Device{Platform: tc.platform}, c, vendors.Options{})
		if err != nil || len(d.Issues) != 1 || d.Issues[0].Code != "count_mismatch" {
			t.Errorf("%s count check", tc.platform)
		}
	}
	c := capture.Capture{Outputs: []capture.Output{
		{Command: "display lldp neighbor-information list", Raw: "Local Interface  Chassis ID       Port ID  System Name"},
		{Command: "display lldp neighbor-information verbose", Raw: "LLDP neighbor-information of port 1[GigabitEthernet1/0/1]:\nLLDP agent nearest-bridge:\n Chassis ID: peer"},
	}}
	d, err := vendors.Decode(t.Context(), device.Device{Platform: vendors.Comware}, c, vendors.Options{})
	if err != nil || len(d.Issues) != 1 || d.Issues[0].Code != "count_mismatch" {
		t.Errorf("Comware zero count check")
	}
}

func TestComwareListEvidence(t *testing.T) {
	t.Parallel()
	list := capture.Output{Command: "display lldp neighbor-information list", Raw: "Local Interface  Chassis ID       Port ID  System Name"}
	detail := capture.Output{Command: "display lldp neighbor-information verbose", Raw: "LLDP neighbor-information of port 1[GigabitEthernet1/0/1]:\nLLDP agent nearest-bridge:\n Chassis ID: peer"}
	rows := list
	rows.Raw += "\nGE1/0/1          chassis          eth0     switch"
	refusal := capture.Output{Command: detail.Command, Failure: failure.CodeRejected}
	for _, tc := range []struct {
		outs []capture.Output
		want evidence.Status
		n    int
	}{
		{[]capture.Output{list}, evidence.StatusComplete, 0},
		{[]capture.Output{rows}, evidence.StatusPartial, 0},
		{[]capture.Output{rows, detail}, evidence.StatusComplete, 1},
		{[]capture.Output{rows, refusal}, evidence.StatusFailed, 0},
		{[]capture.Output{detail}, evidence.StatusComplete, 1},
		{[]capture.Output{list, detail}, evidence.StatusPartial, 1},
	} {
		var reports []vendors.OutputReport
		d, err := vendors.Decode(t.Context(), device.Device{Platform: "h3c"}, capture.Capture{Outputs: tc.outs},
			vendors.Options{OnOutput: func(r vendors.OutputReport) { reports = append(reports, r) }})
		if err != nil {
			t.Fatal(err)
		}
		if got := d.Coverage.Status(swtele.DimNeighbors); got != tc.want || len(d.Neighbors) != tc.n {
			t.Errorf("coverage=%s neighbors=%d, want %s and %d", got, len(d.Neighbors), tc.want, tc.n)
		}
		if len(reports) != len(tc.outs) || reports[0].Status != evidence.StatusComplete {
			t.Errorf("raw reports %+v", reports)
		}
	}
}

func TestCDPRequiresUniqueRemote(t *testing.T) {
	t.Parallel()
	for _, platform := range []string{vendors.IOS, vendors.NXOS} {
		lldp := "Chassis id: abc\nLocal Port id: Eth1/1\nPort id: Eth1/2\nSystem name: "
		local, remote := "Eth1/1", "Eth1/2"
		if platform == vendors.IOS {
			lldp = "----------\nLocal Intf: Gi1/1\nChassis id: abc\nPort id: Gi1/2\nSystem name: "
			local, remote = "Gi1/1", "Gi1/2"
		}
		cdp := func(name string) string {
			return "Device ID: " + name + "\nInterface: " + local + ", Port ID (outgoing port): " + remote + "\nPlatform: Cisco test, Capabilities: Switch"
		}
		for _, tc := range []struct {
			lldp, cdp string
			want      int
		}{
			{lldp + "edge", cdp("EDGE.example."), 1},
			{lldp + "edge.east", cdp("edge.west"), 2},
			{lldp + "first", cdp("second"), 2},
			{lldp + "edge.east\n" + lldp + "edge.west", cdp("edge"), 3},
			{lldp + "edge", cdp("edge.east") + "\n" + cdp("edge.west"), 3},
		} {
			d := decode(t, platform, "core#", out("core#", "show lldp neighbors detail", tc.lldp+"\n"),
				out("core#", "show cdp neighbors detail", tc.cdp+"\n"))
			if got := len(d.Neighbors); got != tc.want || (d.Neighbors[0].Platform != "") != (tc.want == 1) ||
				(len(d.Neighbors[0].ObservedProtocols()) == 2) != (tc.want == 1) {
				t.Errorf("%s neighbors=%+v, want %d", platform, d.Neighbors, tc.want)
			}
		}
	}
}

func TestAlteonRejectionRequiresCompletePortStats(t *testing.T) {
	t.Parallel()
	const body = "Interface statistics for port 1:\nOctets: 10 20\nPer second Interface statistics:\nOctets: 1 2"
	for _, tc := range []struct {
		code failure.Code
		raw  string
		want evidence.Status
	}{
		{failure.CodeRejected, body, evidence.StatusComplete},
		{failure.CodeTimeout, body, evidence.StatusFailed},
		{failure.CodeRejected, strings.TrimSuffix(body, "\nOctets: 1 2"), evidence.StatusFailed},
	} {
		c := capture.Capture{Outputs: []capture.Output{{Command: "/stats/port 1/if", Raw: tc.raw, Failure: tc.code}}}
		var r vendors.OutputReport
		_, err := vendors.Decode(t.Context(), device.Device{Platform: vendors.Alteon}, c, vendors.Options{OnOutput: func(v vendors.OutputReport) { r = v }})
		if err != nil || r.Status != tc.want || (r.Status == evidence.StatusFailed && r.Failure != tc.code) {
			t.Errorf("status=%s failure=%s want=%s", r.Status, r.Failure, tc.want)
		}
	}
}

func TestPlatformContracts(t *testing.T) {
	t.Parallel()
	for _, platform := range vendors.Platforms() {
		alias := " " + strings.ToUpper(platform) + " "
		name, ok := vendors.Resolve(alias, capture.Capture{})
		dims := vendors.ProfileDimensions(platform, true)
		if !ok || !slices.Equal(vendors.Commands(alias), vendors.Commands(name)) ||
			!slices.Equal(vendors.Profile(alias, true), vendors.Profile(platform, true)) ||
			!slices.Equal(vendors.ProfileDimensions(alias, true), dims) ||
			!slices.Equal(vendors.CommandsFor(alias, dims, true), vendors.CommandsFor(platform, dims, true)) {
			t.Fatalf("inconsistent alias %q", platform)
		}
		// Every command the collector can issue must dispatch, including
		// dimensionless commands and concrete instances of prefix steps.
		var outputs []capture.Output
		for _, command := range vendors.Profile(platform, true) {
			outputs = append(outputs, capture.Output{Command: command, Failure: failure.CodeRejected})
		}
		_, err := vendors.Decode(t.Context(), device.Device{Platform: alias}, capture.Capture{Outputs: outputs}, vendors.Options{OnOutput: func(r vendors.OutputReport) {
			if r.Family == "" {
				t.Errorf("%s has no decoder for %q", platform, outputs[r.Index].Command)
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ platform, cmd, config string }{
		{vendors.Comware, "display interface", "sysname test-switch\n"},
		{vendors.NXOS, "show port-channel summary", "hostname test-switch\n"},
	} {
		d, err := vendors.Decode(t.Context(), device.Device{Platform: "custom"}, capture.Capture{Outputs: []capture.Output{{Command: tc.cmd}}}, vendors.Options{})
		if err != nil {
			t.Fatal(err)
		}
		var restored swtele.Device
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &restored); err != nil {
			t.Fatal(err)
		}
		if restored.Identity.Platform != "custom" || restored.DetectedPlatform != tc.platform {
			t.Fatal("lost inventory or detected platform")
		}
		if err := vendors.Overlay(t.Context(), &restored, tc.config, time.Time{}); err != nil || restored.Config.Hostname != "test-switch" {
			t.Fatalf("overlay %s: %v", tc.platform, err)
		}
	}
}

func TestIOSVersion(t *testing.T) {
	t.Parallel()
	const cmd = "show version"
	if !slices.Contains(vendors.Profile("ios", false), cmd) || !slices.Contains(vendors.CommandsFor("ios", []evidence.Dimension{swtele.DimSystem}, true), cmd) {
		t.Fatal("show version must be a default system probe")
	}
	for _, banner := range []string{"Cisco IOS XE Software, Version 17.12.1", "Cisco IOS Software, Test Software (TEST), Version 17.12.1, RELEASE SOFTWARE"} {
		d := decode(t, "ios", "core#", out("core#", cmd, banner+"\ncore uptime is 2 days\nProcessor board ID SYNTH1\nModel Number: Lab-1\n"))
		if d.System.Version != "17.12.1" || d.System.Hostname != "core" || d.System.Serial != "SYNTH1" || d.System.Model != "Lab-1" || d.System.Uptime.Or(0) != 48*time.Hour {
			t.Fatalf("invalid system facts: %+v", d.System)
		}
	}
}

func TestRouteOnlyPlatformDetection(t *testing.T) {
	for _, tc := range []struct{ cmd, body, want string }{
		{"show ip route", "Routing Table for Virtual Router <tenant>", vendors.Hillstone},
		{"show ipv6 route", "IPv6 Routing Table - default - 0 entries", vendors.IOS},
		{"show ip route", "Gateway of last resort is not set", vendors.IOS},
		{"show ip route vrf all", `IP Route Table for VRF "default"`, vendors.NXOS},
		{"show ip route vrf all", "% Invalid input", ""},
		{"show ip route vrf all | include 192.0.2", "Gateway of last resort is not set", ""},
	} {
		c := capture.Capture{Outputs: []capture.Output{{Command: tc.cmd, Raw: tc.body}}}
		if got, ok := vendors.Resolve("", c); ok != (tc.want != "") || got != tc.want {
			t.Errorf("Resolve(%q) = %q, want %q", tc.cmd, got, tc.want)
		}
	}
}
