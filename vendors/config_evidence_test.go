package vendors_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func TestInvalidConfigIsNotDefaulted(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ platform, header, command, field string }{
		{"nxos", "interface Ethernet1/1\n  switchport mode trunk", "switchport trunk allowed vlan PRIVATE", "allowed"},
		{"nxos", "interface Ethernet1/1\n  switchport mode trunk", "switchport trunk allowed vlan 4095", "allowed"},
		{"nxos", "interface Ethernet1/1\n  switchport mode trunk", "switchport trunk allowed vlan add", "allowed"},
		{"nxos", "interface Ethernet1/1\n  switchport mode trunk", "switchport trunk allowed vlan 10 20", "allowed"},
		{"nxos", "interface Ethernet1/1\n  switchport mode trunk", "switchport trunk allowed vlan +10", "allowed"},
		{"nxos", "interface Ethernet1/1\n  switchport mode trunk", "switchport trunk native vlan 0", "pvid"},
		{"nxos", "interface Ethernet1/1\n  switchport", "switchport access vlan +1", "pvid"},
		{"nxos", "interface Ethernet1/1\n  switchport mode access", "switchport access vlan", "pvid"},
		{"nxos", "interface Ethernet1/1\n  switchport", "switchport mode PRIVATE", "mode"},
		{"nxos", "interface Ethernet1/1\n  switchport mode trunk", "switchport mode PRIVATE", "mode"},
		{"nxos", "interface Ethernet1/1\n  switchport mode trunk", "channel-group PRIVATE mode active", "aggregate"},
		{"comware", "interface GigabitEthernet1/0/1\n  port link-type trunk", "port trunk permit vlan 10 PRIVATE", "allowed"},
		{"comware", "interface GigabitEthernet1/0/1\n  port link-type trunk", "port trunk permit vlan 10 to 1", "allowed"},
		{"comware", "interface GigabitEthernet1/0/1\n  port link-type trunk", "port trunk permit vlan", "allowed"},
		{"comware", "interface GigabitEthernet1/0/1\n  port link-type access", "port access vlan PRIVATE", "pvid"},
		{"comware", "interface GigabitEthernet1/0/1\n  port link-type hybrid", "port hybrid vlan 10 PRIVATE", "allowed"},
		{"comware", "interface GigabitEthernet1/0/1\n  port link-type trunk", "port link-mode PRIVATE", "mode"},
		{"comware", "interface GigabitEthernet1/0/1\n  port link-type trunk", "port link-aggregation group PRIVATE", "aggregate"},
		{"comware", "interface GigabitEthernet1/0/1\n  port link-mode bridge", "port link-type PRIVATE", "mode"},
	} {
		t.Run(tt.platform+"/"+tt.command, func(t *testing.T) {
			t.Parallel()
			d := swtele.New(device.Device{Platform: tt.platform}, time.Now())
			if err := vendors.Overlay(t.Context(), d, tt.header+"\n  "+tt.command+"\n", d.Observed); err != nil {
				t.Fatal(err)
			}
			if d.Coverage.Status(swtele.DimConfig) != evidence.StatusPartial || len(d.Issues) != 1 || d.Issues[0].Source == nil || d.Issues[0].Source.Line != 3 {
				t.Fatalf("coverage %s, issues %+v", d.Coverage.Status(swtele.DimConfig), d.Issues)
			}
			b, err := json.Marshal(d.Issues)
			if err != nil || strings.Contains(string(b), "PRIVATE") {
				t.Fatalf("unsafe issue %s %v", b, err)
			}
			p := d.Config.Port(strings.Fields(tt.header)[1])
			if p == nil || tt.field == "allowed" && p.Allowed != nil || tt.field == "pvid" && p.PVID.OK || tt.field == "mode" && p.Mode != swtele.ModeUnknown || tt.field == "aggregate" && p.Aggregate != "" {
				t.Fatalf("inferred value after failure: %+v", p)
			}
			if slices.Contains(p.Defaulted, tt.field) || !slices.Equal(p.Defaulted, p.Intent().Defaulted) {
				t.Fatalf("stale defaults %v, projected %v", p.Defaulted, p.Intent().Defaulted)
			}
			if tt.field == "mode" && (p.PVID.OK || p.Allowed != nil) || tt.field == "pvid" && p.Mode == swtele.ModeAccess && p.Allowed != nil {
				t.Fatalf("derived VLANs survived invalid input: %+v", p)
			}
		})
	}
}

func TestPortConfigDefaultsAndVLANs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, platform, port, body string
		mode                       swtele.PortMode
		pvid                       int
		allowed                    string
		defaulted                  []string
	}{
		{"nxos access defaults", "nxos", "Ethernet1/1", "switchport", swtele.ModeAccess, 1, "1", []string{"mode", "pvid"}},
		{"nxos explicit access", "nxos", "Ethernet1/1", "switchport\n switchport mode access\n switchport access vlan 10", swtele.ModeAccess, 10, "10", nil},
		{"nxos trunk defaults", "nxos", "Ethernet1/1", "switchport mode trunk", swtele.ModeTrunk, 1, "1-4094", []string{"allowed", "pvid"}},
		{"nxos explicit empty", "nxos", "Ethernet1/1", "switchport mode trunk\n switchport trunk allowed vlan none", swtele.ModeTrunk, 1, "none", []string{"pvid"}},
		{"nxos ranges", "nxos", "Ethernet1/1", "switchport mode trunk\n switchport trunk allowed vlan 1, 20-22\n switchport trunk allowed vlan add 10, 12", swtele.ModeTrunk, 1, "1,10,12,20-22", []string{"pvid"}},
		{"comware access defaults", "comware", "GigabitEthernet1/0/1", "port link-mode bridge", swtele.ModeAccess, 1, "1", []string{"admin", "mode", "pvid"}},
		{"comware explicit hybrid", "comware", "GigabitEthernet1/0/1", "undo shutdown\n port link-type hybrid\n undo port hybrid vlan 1\n port hybrid vlan 10 to 12 tagged\n port hybrid vlan 20 untagged\n port hybrid pvid vlan 20", swtele.ModeHybrid, 20, "10-12,20", nil},
		{"comware routed aggregate", "comware", "RAGG1", "undo shutdown", swtele.ModeRouted, 0, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := swtele.New(device.Device{Platform: tc.platform}, time.Unix(0, 0))
			if err := vendors.Overlay(t.Context(), d, "interface "+tc.port+"\n "+tc.body+"\n", d.Observed); err != nil {
				t.Fatal(err)
			}
			got := d.Config.Port(tc.port).Intent()
			if !d.Coverage.Complete(swtele.DimConfig) || len(d.Issues) != 0 || got.Mode != tc.mode || got.PVID != tc.pvid || got.Allowed != tc.allowed || !slices.Equal(got.Defaulted, tc.defaulted) {
				t.Fatalf("intent=%+v issues=%+v", got, d.Issues)
			}
		})
	}
}

func TestConfigPortAliasesConflict(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Platform: "nxos"}, time.Now())
	if err := vendors.Overlay(t.Context(), d, "interface Ethernet1/1\n shutdown\ninterface Eth1/1\n no shutdown\n", d.Observed); err != nil {
		t.Fatal(err)
	}
	if d.Coverage.Complete(swtele.DimConfig) || d.Config.Port("Eth1/1") != nil || d.Config.Port("Ethernet1/1") != nil {
		t.Fatal("ambiguous port intent")
	}
}

func BenchmarkPortConfigOverlay(b *testing.B) {
	const ports = 128
	var buf strings.Builder
	for i := 1; i <= ports; i++ {
		fmt.Fprintf(&buf, "interface Ethernet1/%d\n  switchport mode trunk\n  switchport trunk allowed vlan 10-100,200\n", i)
	}
	raw := buf.String()
	at, ctx := time.Unix(1, 0).UTC(), b.Context()
	b.SetBytes(int64(len(raw)))
	for b.Loop() {
		d := swtele.New(device.Device{Platform: "nxos"}, at)
		if err := vendors.Overlay(ctx, d, raw, at); err != nil {
			b.Fatal(err)
		}
		if d.Config == nil || len(d.Config.Ports) != ports || d.Coverage.Status(swtele.DimConfig) != evidence.StatusComplete {
			b.Fatal("incomplete configuration")
		}
	}
}
