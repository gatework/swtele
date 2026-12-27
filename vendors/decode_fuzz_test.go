package vendors_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele/vendors"
)

// FuzzDecodeVendors varies the syntax and the body independently. Each
// successful decode must account for its response and be safe to archive.
func FuzzDecodeVendors(f *testing.F) {
	seeds := []struct {
		platform, command, body string
	}{
		{vendors.Comware, "display interface", "GigabitEthernet1/0/1\nCurrent state: UP\n VLAN permitted: 1,10-20"},
		{vendors.NXOS, "show ip arp vrf all", "IP ARP Table for context blue\nTotal number of entries: 1\n192.0.2.1 0.5 INCOMPLETE Vlan10"},
		{vendors.IOS, "show interfaces", "Gi1/1 is up, line protocol is up\n9 packets output, 90 bytes"},
		{vendors.Hillstone, "show statistics-set predef_if_bw current", "Interface ethernet0/1 Vsys 1 last 0sec : up 1 down 0"},
		{vendors.Alteon, "/info/l3/ospf/nbr", "OSPF is disabled."},
		{vendors.PANOS, "show routing fib", "virtual-router name: blue\nnumber of fib entries shown: 0\nid destination nexthop flags interface mtu"},
	}
	commands := make([][]string, len(seeds))
	for i, seed := range seeds {
		commands[i] = vendors.Profile(seed.platform, true)
		j := slices.Index(commands[i], seed.command)
		if j < 0 {
			f.Fatalf("seed command absent from %s profile", seed.platform)
		}
		f.Add(uint8(i), uint8(j), seed.body)
	}
	f.Fuzz(func(t *testing.T, platform, command uint8, body string) {
		if len(body) > 64<<10 {
			t.Skip()
		}
		i := int(platform) % len(seeds)
		cmd := commands[i][int(command)%len(commands[i])]
		c := capture.Capture{Outputs: []capture.Output{out("sw#", cmd, body+"\n")}}
		var reports []vendors.OutputReport
		d, err := vendors.Decode(t.Context(), device.Device{Platform: seeds[i].platform}, c,
			vendors.Options{OnOutput: func(r vendors.OutputReport) { reports = append(reports, r) }})
		if err != nil {
			t.Fatal(err)
		}
		if len(reports) != 1 || reports[0].Index != 0 || reports[0].Family == "" ||
			reports[0].Unparsed > 0 && reports[0].Status == evidence.StatusComplete {
			t.Fatalf("invalid output accounting: %+v", reports)
		}
		if _, err := json.Marshal(d); err != nil {
			t.Fatal(err)
		}
	})
}
