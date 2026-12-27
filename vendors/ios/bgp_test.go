package ios_test

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/ios"
)

func TestIPv6BGPSummary(t *testing.T) {
	t.Parallel()
	const command = "show bgp ipv6 unicast summary"
	if !slices.Equal(ios.Feeds(command), []evidence.Dimension{swtele.DimBGP}) {
		t.Fatal("IPv6 BGP summary must feed BGP coverage")
	}
	const header = "For address family: IPv6 Unicast\nNeighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd\n"
	const rows = "2001:db8:ffff:100::1\n   4 64512 10 12 15 0 0 12:05:00 0\n" +
		"2001:db8::2 4 64513 0 0 0 0 0 never Idle (Admin)\n" +
		"192.0.2.3 4 64514 20 30 15 0 0 01:02:03 8\n"
	for _, tc := range []struct {
		body  string
		want  evidence.Status
		peers int
	}{
		{header + rows, evidence.StatusComplete, 3},
		{header + rows + "2001:db8::4\n", evidence.StatusPartial, 3},
		{"", evidence.StatusPartial, 0},
		{"% Invalid input detected at '^' marker.", evidence.StatusFailed, 0},
	} {
		c := capture.Capture{Outputs: []capture.Output{{Command: command, Raw: tc.body}}}
		d, err := ios.Decode(t.Context(), device.Device{}, c, ios.Options{})
		if err != nil || d.Coverage.Status(swtele.DimBGP) != tc.want || len(d.L3.Peers) != tc.peers {
			t.Fatalf("want coverage %v, peers %d, got %+v (%v)", tc.want, tc.peers, d, err)
		}
		if tc.peers == 0 {
			if len(d.L3.PeerTables) != 0 {
				t.Fatal("absent body produced an observed table")
			}
			continue
		}
		ps := d.L3.Peers
		if len(d.L3.PeerTables) != 1 || !ps[0].Established || ps[0].Prefixes.Or(-1) != 0 ||
			ps[1].State != "Idle (Admin)" || ps[1].Established || ps[2].Family != "ipv6" || !ps[2].Address.Is4() {
			t.Fatalf("session facts %+v", ps)
		}
	}
}
