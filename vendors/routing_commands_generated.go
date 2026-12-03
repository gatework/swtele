// Code generated from net-connector RoutingReader declarations by go generate ./vendors. DO NOT EDIT.
package vendors

var routingProbes = map[string][]routingProbe{
	"h3c_wireless": {
		{command: "display ip routing-table", kind: "table", family: "ipv4"},
		{command: "display ospf peer", kind: "ospf", family: "ipv4"},
		{command: "display lldp neighbor-information list", kind: "lldp"},
		{command: "display lldp neighbor-information verbose", kind: "lldp"},
		{command: "display bgp peer ipv4 unicast", kind: "bgp", family: "ipv4", optional: true},
		{command: "display ip routing-table all-routes", kind: "table", family: "ipv4", optional: true},
		{command: "display ipv6 routing-table", kind: "table", family: "ipv6", optional: true},
	},
	"h3c": {
		{command: "display ip routing-table", kind: "table", family: "ipv4"},
		{command: "display ospf peer", kind: "ospf", family: "ipv4"},
		{command: "display lldp neighbor-information list", kind: "lldp"},
		{command: "display lldp neighbor-information verbose", kind: "lldp"},
		{command: "display bgp peer ipv4 unicast", kind: "bgp", family: "ipv4", optional: true},
		{command: "display ip routing-table all-routes", kind: "table", family: "ipv4", optional: true},
		{command: "display ipv6 routing-table", kind: "table", family: "ipv6", optional: true},
	},
	"cisco_nxos": {
		{command: "show ip route vrf all", kind: "table", family: "ipv4"},
		{command: "show ip ospf neighbors vrf all", kind: "ospf", family: "ipv4"},
		{command: "show bgp vrf all all summary", kind: "bgp"},
		{command: "show lldp neighbors detail", kind: "lldp"},
		{command: "show cdp neighbors detail", kind: "cdp"},
		{command: "show ipv6 route vrf all", kind: "table", family: "ipv6", optional: true},
	},
	"cisco_ios": {
		{command: "show ip route", kind: "table", family: "ipv4"},
		{command: "show ipv6 route", kind: "table", family: "ipv6"},
		{command: "show ip ospf neighbor", kind: "ospf", family: "ipv4"},
		{command: "show ip bgp summary", kind: "bgp", family: "ipv4"},
		{command: "show lldp neighbors detail", kind: "lldp"},
		{command: "show cdp neighbors detail", kind: "cdp"},
		{command: "show bgp ipv6 unicast summary", kind: "bgp", family: "ipv6", optional: true},
	},
	"radware": {
		{command: "/info/l3/route/dump", kind: "table", family: "ipv4"},
		{command: "/info/l3/bgp/summary", kind: "bgp"},
		{command: "/info/l3/ospf/nbr", kind: "ospf", family: "ipv4"},
	},
	"palo_alto": {
		{command: "show routing fib", kind: "table"},
		{command: "show routing protocol ospf neighbor", kind: "ospf", family: "ipv4"},
		{command: "show routing protocol bgp summary", kind: "bgp"},
		{command: "show lldp neighbors all", kind: "lldp"},
	},
	"hillstone": {
		{command: "show ip route", kind: "table", family: "ipv4"},
		{command: "show ip ospf neighbor", kind: "ospf", family: "ipv4"},
		{command: "show ip bgp summary", kind: "bgp", family: "ipv4"},
		{command: "show lldp neighbor-information", kind: "lldp"},
		{command: "show ipv6 route", kind: "table", family: "ipv6", optional: true},
	},
}
