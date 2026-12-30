package locate_test

import (
	"maps"
	"net/netip"
	"testing"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
)

func TestGatewayVirtualScope(t *testing.T) {
	t.Parallel()
	g := locate.Gateway{Interface: "Vlan100", VLAN: 100, VRF: "blue"}
	var rows []swtele.ARPEntry
	for i, s := range []string{"0000.5e00.0101", "0000.0c07.ac01", "0000.0c9f.f100", "0000.5e00.0201", "0000.5e00.0100", "0000.0c07.ac11", "0000.0c07.ac11", "0000.0c07.ac11", "0000.0c07.ac11", "0000.0c07.ac11"} {
		mac, err := swtele.ParseMAC(s)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, swtele.ARPEntry{IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), MAC: mac, Interface: g.Interface, VLAN: g.VLAN, VRF: g.VRF})
	}
	rows[5].Interface = "Vlan200"
	rows[6].VLAN = 200
	rows[7].VRF = "green"
	rows[8].Incomplete = true
	conflict := rows[9]
	conflict.MAC = swtele.MAC{2, 1}
	rows = append(rows, conflict)
	want := map[string]string{"192.0.2.1": "vrrp", "192.0.2.2": "hsrp", "192.0.2.3": "hsrp"}
	if got := g.VirtualAddresses(rows); !maps.Equal(got, want) {
		t.Fatal(got)
	}
}
