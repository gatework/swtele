// Package operator exposes the swtele operator tasks to linked clients.
package operator

import (
	op "github.com/gatework/netops/operator"
	domain "github.com/gatework/swtele/internal/cli"
)

// Operations returns the executable tasks and human-operated routes.
func Operations() []op.Operation {
	return op.Catalog(domain.OperatorCommands(), domain.RunOperation, []op.Route{
		{Path: "assets.history", Effect: "read", Flags: "batch from to"},
		{Path: "history", Effect: "read", Operands: "target", Flags: "batch from to"},
		{Path: "inventory.list", Effect: "read"},
		{Path: "inventory.show", Effect: "read", Operands: "target"},
		{Path: "ledger.arp", Effect: "read", Flags: "ip mac device vlan vrf from to batch"},
		{Path: "ledger.fdb", Effect: "read", Flags: "mac device vlan from to batch"},
		{Path: "ledger.changes", Effect: "read", Flags: "kind from to batch"},
		{Path: "ledger.diff", Effect: "read", Flags: "kind"},
		{Path: "ledger.evpn", Effect: "read", Flags: "ip mac vrf fabric vni at batch"},
		{Path: "risk.history", Effect: "read", Flags: "from to batch"},
		{Path: "path.access", Effect: "read", Operands: "target", Flags: "to why batch"},
		{Path: "topology.map", Effect: "read", Flags: "batch"},
		{Path: "trend", Effect: "read", Flags: "metric port batches sustained resolution from to"},
		{Path: "watch", Effect: "watch", Flags: "once every"},
		{Path: "cache.status", Effect: "read"},
		{Path: "network.scope.list", Effect: "read", Flags: "at scope"},
		{Path: "network.scope.show", Effect: "read", Operands: "target", Flags: "at scope"},
		{Path: "network.subnet.list", Effect: "read", Flags: "at scope"},
		{Path: "network.subnet.show", Effect: "read", Operands: "target", Flags: "at scope"},
		{Path: "topology.link.list", Effect: "read", Flags: "at scope"},
		{Path: "topology.link.show", Effect: "read", Operands: "target", Flags: "at scope"},
		{Path: "topology.node.list", Effect: "read", Flags: "at scope"},
		{Path: "topology.node.show", Effect: "read", Operands: "target", Flags: "at scope"},
		{Path: "locate", Effect: "read", Operands: "target", Flags: "why batch"},
		{Path: "route", Effect: "read", Operands: "target", Flags: "vrf detail batch"},
		{Path: "path", Effect: "read", Operands: "source destination", Flags: "batch"},
		{Path: "topology", Effect: "read", Flags: "detail batch"},
		{Path: "topology.peers", Effect: "read", Flags: "protocol vrf batch"},
		{Path: "assets.software", Effect: "read", Flags: "detail batch"},
		{Path: "assets.hardware", Effect: "read", Flags: "detail batch"},
		{Path: "assets.optics", Effect: "read", Flags: "detail batch"},
		{Path: "device", Effect: "read", Operands: "target", Flags: "batch"},
		{Path: "devices", Effect: "read", Flags: "batch"},
		{Path: "port", Effect: "read", Flags: "batch"},
		{Path: "endpoints", Effect: "read", Flags: "batch"},
		{Path: "discover", Effect: "read", Flags: "batch"},
		{Path: "health", Effect: "read", Flags: "severity fail-on batch"},
		{Path: "report", Effect: "read", Flags: "batch"},
		{Path: "risk", Effect: "read", Flags: "batch"},
		{Path: "errors", Effect: "read", Flags: "batch"},
		{Path: "optics", Effect: "read", Flags: "batch"},
		{Path: "capacity", Effect: "read", Flags: "batch"},
		{Path: "flap", Effect: "read", Flags: "batch"},
		{Path: "ledger.list", Effect: "read"},
		{Path: "collect", Effect: "collect", Flags: "max-age dry-run"},
		{Path: "settings.show", Effect: "read"},
		{Path: "settings.validate", Effect: "read"},
		{Path: "snapshot.list", Effect: "read"},
		{Path: "snapshot.show", Effect: "read", Operands: "target"},
	})
}
