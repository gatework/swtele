package nxos_test

import (
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/nxos"
)

func TestMinimumLinksBelongsToOneGroup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, lines string
		want        swtele.Opt[int]
		conflict    bool
	}{
		{"reported", "  minimum links 2\n", swtele.Some(2), false},
		{"unknown", "", swtele.Opt[int]{}, false},
		{"other group", "port-channel102 is up\n minimum links 2\n", swtele.Opt[int]{}, false},
		{"conflict", " minimum links 1\n minimum links 2\n", swtele.Opt[int]{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, err := nxos.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{
				out("show port-channel summary", pc),
				out("show interface", "port-channel101 is up\n"+tc.lines),
			}}, nxos.Options{})
			if err != nil || d.Aggregate("Po101") == nil || d.Aggregate("Po101").MinLinks != tc.want || d.Coverage.Complete(swtele.DimInterfaces) == tc.conflict {
				t.Fatalf("group %+v issues %+v err %v", d.Aggregates, d.Issues, err)
			}
		})
	}
}
