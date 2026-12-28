package vendors_test

import (
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func decodeLinkConflict(t *testing.T, platform, command string, outputs ...capture.Output) *swtele.Device {
	t.Helper()
	d, err := vendors.Decode(t.Context(), device.Device{Platform: platform},
		capture.Capture{Prompt: "sw#", Outputs: outputs}, vendors.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Coverage.Status(swtele.DimInterfaces) != evidence.StatusPartial || len(d.Issues) != 1 {
		t.Fatalf("ambiguous interface evidence not isolated: %+v, %+v", d.Coverage, d.Issues)
	}
	for _, dim := range d.Coverage.Dimensions() {
		if dim != swtele.DimInterfaces && !d.Coverage.Complete(dim) {
			t.Errorf("interface conflict degraded %s", dim)
		}
	}
	if source := d.Issues[0].Source; source == nil || source.Command != command || source.Line < 2 {
		t.Fatalf("lost conflicting row provenance: %+v", source)
	}
	return d
}

func TestDuplicateInterfaceSummary(t *testing.T) {
	t.Parallel()
	const header = "Port         Name               Status       Vlan  Duplex  Speed  Type\n"
	const enabled = "Gi1/0/1                         connected    10    full    1000   copper\n"
	const disabled = "Gi1/0/1                         disabled     10    auto    auto   copper\n"
	const brief = "Interface Link Speed Duplex Type PVID Description\n"
	for _, tc := range []struct {
		name, platform, command, body, port string
	}{
		{"disabled first", vendors.IOS, "show interfaces status", header + disabled + enabled, "Gi1/0/1"},
		{"enabled first", vendors.IOS, "show interfaces status", header + enabled + disabled, "Gi1/0/1"},
		{"repeated", vendors.NXOS, "show interface status", header + disabled + disabled, "Gi1/0/1"},
		{"alias", vendors.Comware, "display interface brief", brief + "GE1/0/1 UP 1G F A 10\nGigabitEthernet1/0/1 ADM 1G F A 10\n", "GE1/0/1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := decodeLinkConflict(t, tc.platform, tc.command, out("sw#", tc.command, tc.body))
			p := d.Interfaces.Get(tc.port)
			if p == nil || p.Admin != swtele.StateUnknown || p.Oper != swtele.StateUnknown || p.DownCause != swtele.CauseNone {
				t.Fatalf("row order selected a link state: %+v", p)
			}
			if p.Switching == nil || p.Switching.PVID.Or(0) != 10 {
				t.Fatalf("lost unrelated VLAN evidence: %+v", p)
			}
		})
	}
}

func TestIOSManagementAndPhysicalInterfaces(t *testing.T) {
	t.Parallel()
	const body = "GigabitEthernet0/0 is up, line protocol is up\n" +
		"GigabitEthernet0/0/1 is up, line protocol is up\n"
	d := decode(t, vendors.IOS, "sw#", out("sw#", "show interfaces", body))
	if p := d.Interfaces.Get("Gi0/0"); p == nil || p.Kind != swtele.KindMgmt {
		t.Fatalf("management interface misclassified: %+v", p)
	}
	if p := d.Interfaces.Get("Gi0/0/1"); p == nil || p.Kind != swtele.KindPhysical {
		t.Fatalf("physical slot port misclassified: %+v", p)
	}
}
