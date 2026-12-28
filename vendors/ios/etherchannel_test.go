package ios_test

import (
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/ios"
)

const ecHeader = "Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n"

func etherchannel(t *testing.T, body string) *swtele.Device {
	t.Helper()
	c := capture.Capture{Outputs: []capture.Output{{Command: "show etherchannel summary", Raw: body}}}
	d, err := ios.Decode(t.Context(), device.Device{}, c, ios.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestEtherchannelRejectsAmbiguousEvidence(t *testing.T) {
	t.Parallel()
	const row = "81 Po81(SU) LACP Gi1/0/1(P)"
	for _, tc := range []struct{ name, raw string }{
		{"missing rows", ""},
		{"empty active group", "81 Po81(SU) LACP --"},
		{"truncated member", row + " Gi1/0/2("},
		{"truncated continuation", row + "\n  Gi1/0/2(P) Gi1/0/3("},
		{"trailing text", row + " garbage"},
		{"joined members", row + "Gi1/0/2(D)"},
		{"incomplete row", "81 Po81(SU) LACP"},
		{"orphan continuation", "  Gi1/0/1(P)"},
		{"unknown flag", row + " Gi1/0/2(X)"},
		{"mixed member flags", "81 Po81(SU) LACP Gi1/0/1(PD)"},
		{"mixed group flags", "81 Po81(SUD) LACP Gi1/0/1(P)"},
		{"down group forwarding", "81 Po81(SD) LACP Gi1/0/1(P)"},
		{"duplicate group", row + "\n81 Po81(SU) LACP Gi1/0/2(P)"},
		{"alias collision", row + "\n  GigabitEthernet1/0/1(D)"},
		{"cross group collision", row + "\n82 Po82(RU) LACP Gi1/0/1(P)"},
		{"group mismatch", "81 Po82(SU) LACP Gi1/0/1(P)"},
		{"protocol", "81 Po81(SU) unknown Gi1/0/1(P)"},
		{"memberless then group", "80 Po80(SU) LACP\n" + row},
		{"duplicate header", row + "\n" + ecHeader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := etherchannel(t, ecHeader+tc.raw)
			if d.Coverage.Status(swtele.DimAggregates) != evidence.StatusPartial || len(d.Aggregates) != 0 || len(d.Issues) == 0 {
				t.Fatalf("invalid table trusted, coverage %v, groups %d", d.Coverage.Status(swtele.DimAggregates), len(d.Aggregates))
			}
		})
	}
}

func TestEtherchannelWrappedMembers(t *testing.T) {
	t.Parallel()
	const preamble = "Flags: D - down        P - bundled in port-channel\n        I - stand-alone    s - suspended\nNumber of channel-groups in use: 2\nNumber of aggregators: 2\n"
	d := etherchannel(t, preamble+ecHeader+"81 Po81(SU) LACP\n\tGi1/0/1(P)  Twe2/0/1(D)\n    Te1/0/2(s)\n  82 Po82(RU) - Fa1/1(P)\n")
	if !d.Coverage.Complete(swtele.DimAggregates) || len(d.Aggregates) != 2 {
		t.Fatalf("valid summary not recognized: %+v", d.Issues)
	}
	a, b := d.Aggregates[0], d.Aggregates[1]
	if a.Name != "Port-channel81" || a.Mode != swtele.AggLACP || len(a.Members) != 3 || len(a.Selected()) != 1 ||
		a.Members[0].Port != "GigabitEthernet1/0/1" || a.Members[2].Status != "s" || b.Mode != swtele.AggStatic || len(b.Selected()) != 1 {
		t.Fatalf("unexpected groups %+v", d.Aggregates)
	}
}

func TestEtherchannelRequiresCountAgreement(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw  string
		want evidence.Status
	}{
		{"Number of channel-groups in use: 0\n" + ecHeader, evidence.StatusComplete},
		{"Number of channel-groups in use: 1\n" + ecHeader, evidence.StatusPartial},
		{"Number of channel-groups in use: 1\n" + ecHeader + "81 Po81(SD) - --", evidence.StatusComplete},
		{"Number of channel-groups in use: 2\n" + ecHeader + "81 Po81(SU) LACP Gi1/0/1(P)", evidence.StatusPartial},
	} {
		d := etherchannel(t, tc.raw)
		if got := d.Coverage.Status(swtele.DimAggregates); got != tc.want {
			t.Errorf("count coverage %v, want %v", got, tc.want)
		}
	}
}
