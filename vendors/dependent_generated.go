// Code generated from net-connector collection drivers. DO NOT EDIT.
package vendors

// AlteonTablePagerPattern identifies the continuation prompt for long Alteon tables.
const AlteonTablePagerPattern = "(?im)^[ \\t]*(?:\\x1b\\[[0-9;]*m)*Press q to quit, any other key to continue(?:\\x1b\\[[0-9;]*m)*"

var dependentReads = map[string][]DependentRead{
	"h3c_wireless": {
		{Command: "display bgp peer ipv4 unicast", Feature: "bgp"},
		{Command: "display ip routing-table all-routes", Feature: "vrf"},
		{Command: "display ipv6 routing-table", Feature: "ipv6"},
		{Command: "display irf", Feature: "", ExceptModels: []string{"WX2580X"}},
		{Command: "display irf link", Feature: "", ExceptModels: []string{"WX2580X"}},
		{Command: "display ospf peer", Feature: "", ExceptModels: []string{"WX5540H", "WX5540X"}},
	},
	"h3c": {
		{Command: "display bgp peer ipv4 unicast", Feature: "bgp"},
		{Command: "display ip routing-table all-routes", Feature: "vrf"},
		{Command: "display ipv6 routing-table", Feature: "ipv6"},
	},
	"cisco_nxos": {
		{Command: "show ipv6 route vrf all", Feature: "ipv6"},
	},
	"cisco_ios": {
		{Command: "show ip route vrf {vrf}", Feature: "vrf"},
		{Command: "show ipv6 route vrf {vrf}", Feature: "ipv6"},
		{Command: "show bgp ipv6 unicast summary", Feature: "bgp_ipv6"},
	},
	"radware": {
		{Command: "/info/l3/ip", Feature: "", AfterRuntime: true},
	},
	"hillstone": {
		{Command: "show ip route vrouter {vrf}", Feature: "vrf"},
		{Command: "show ipv6 route", Feature: "ipv6"},
	},
}
