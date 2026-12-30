package operator

import native "github.com/gatework/netops/v2/operator"

// managedAccess records the reviewed side effects and supported resource bounds.
func managedAccess(ops []native.Operation) []native.Operation {
	return native.DeclareAccess(ops, []native.AccessGroup{
		{Effect: "collect", Permission: "collect", Scope: "observation", Names: "refresh"},
		{Effect: "collect", Permission: "collect", Scope: "environment", Names: "assets.hardware.live assets.hardware.collect assets.optics.live assets.optics.collect assets.software.live assets.software.collect cache.import capacity.live capacity.collect collect device.live device.collect devices.live devices.collect discover.live discover.collect endpoints.live endpoints.collect errors.live errors.collect flap.live flap.collect health.live health.collect ledger.backfill ledger.build locate.live locate.collect optics.live optics.collect path.live path.collect path.access.live path.access.collect port.live port.collect report.live report.collect risk.live risk.collect route.live route.collect topology.live topology.collect topology.map.live topology.map.collect topology.peers.live topology.peers.collect"},
		{Effect: "operator_cli", Permission: "operator_cli", Scope: "environment", Names: "inventory.add inventory.remove inventory.restore inventory.sync inventory.update ledger.prune network.scope.add network.scope.remove network.scope.update network.subnet.add network.subnet.remove network.subnet.update settings.import topology.link.add topology.link.remove topology.link.update topology.node.add topology.node.remove topology.node.update"},
		{Effect: "plan", Permission: "plan+save", Scope: "environment", Names: "discover.export report.export topology.export"},
		{Effect: "read", Permission: "read", Scope: "environment", Names: "situation telemetry.catalog telemetry.coverage telemetry.summary patrol review current collections members model diagnose triage intent drift measurement dependencies redundancy impact assets.hardware assets.history assets.optics assets.software cache.status capacity collect.preview device devices discover endpoints errors flap health history inventory.list ledger.arp ledger.changes ledger.diff ledger.evpn ledger.fdb ledger.list ledger.prune.preview locate network.scope.list network.scope.show network.subnet.list network.subnet.show optics path path.access port report risk risk.history route snapshot.list topology topology.link.list topology.link.show topology.map topology.node.list topology.node.show topology.peers trend"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "device.detail"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "cache.import.preview inventory.show settings.import.preview settings.show settings.validate snapshot.show"},
		{Effect: "watch", Permission: "watch+collect", Scope: "environment", Names: "watch"},
	})
}
