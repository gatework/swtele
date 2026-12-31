package operator

import (
	"strings"

	"github.com/spf13/cobra"

	op "github.com/gatework/netops/v2/operator"
)

// Routes expose business filters explicitly. The CLI owns flag types and defaults.
func routes(root *cobra.Command, bound bool) []op.Route {
	const ports = "desc desc-mismatch drift errors flapping growing half-duplex idle kind macs-above mode no-desc port rate-above role speed-below status util-above vlan"
	const findings = "category detail exclude-rule fail-on new resolved severity"
	const place = "at fabric scope site vlan vni vrf why"
	reads := []op.Route{
		{Path: "assets.hardware"}, {Path: "assets.history", Flags: "from to"}, {Path: "assets.optics"},
		{Path: "assets.software", Flags: "detail non-compliant"},
		{Path: "capacity", Flags: "detail free-below hot idle-days"},
		{Path: "device"}, {Path: "devices", Flags: "cpu-above fan-psu-fault incomplete irf-no-mad irf-split mem-above model platform score-below single-uplink stale-config temp-alarm version"},
		{Path: "discover"}, {Path: "endpoints", Flags: "behind-unmanaged desc ip-conflict moved-since moves-above new-since oui port subnet vlan"},
		{Path: "errors", Flags: ports}, {Path: "flap", Flags: findings}, {Path: "health", Flags: findings},
		{Path: "history", Operands: "target", Flags: "from to"},
		{Path: "ledger.arp", Flags: "ip mac device vlan vrf from to"}, {Path: "ledger.fdb", Flags: "ip mac device vlan from to"},
		{Path: "ledger.changes", Flags: "kind gaps from to"}, {Path: "ledger.diff", Flags: "kind"},
		{Path: "ledger.evpn", Flags: "ip mac vrf fabric vni at"},
		{Path: "locate", Flags: place + " exact-only"},
		{Path: "optics", Flags: "abnormal abnormal-margin abnormal-spread dark idle-module level margin-below no-dom non-original port speed swapped type vendor"},
		{Path: "path", Operands: "source destination", Flags: "detail dst-scope dst-vrf src-scope src-vrf"},
		{Path: "path.access", Operands: "target", Flags: place + " to"}, {Path: "port", Flags: ports},
		{Path: "report", Flags: "severity fail-on"}, {Path: "risk", Flags: findings + " rule"}, {Path: "risk.history", Flags: "from to"},
		{Path: "route", Operands: "target", Flags: "detail vrf"}, {Path: "topology", Flags: "any-mismatch hops mismatch state"},
		{Path: "topology.map", Flags: "at scope site vlan"}, {Path: "topology.peers", Flags: "protocol vrf"},
		{Path: "trend", Flags: "metric port batches sustained resolution from to"},
	}
	items := serviceRoutes(bound)
	// These read-only workflows deliberately have no .live or .collect routes.
	items = append(items,
		op.Route{Path: "device", Action: "detail", Effect: "read", Operands: "target", Flags: "batch"},
		op.Route{Path: "intent", Effect: "read", Flags: "target port batch compare device-key", Required: "port"},
		op.Route{Path: "drift", Effect: "read", Flags: "target port batch device-key", Required: "port"},
		op.Route{Path: "measurement", Effect: "read", Flags: "target port metric batch compare device-key", Required: "metric"},
		op.Route{Path: "dependencies", Effect: "read", Flags: "target port depth direction batch device-key limit"},
		op.Route{Path: "impact", Effect: "read", Flags: "target port depth batch device-key limit maintenance each-member vlan compare detail"},
		op.Route{Path: "redundancy", Effect: "read", Flags: "target port batch device-key limit"},
		op.Route{Path: "situation", Effect: "read", Flags: "batch compare site-key section limit cursor"},
		op.Route{Path: "telemetry.catalog", Effect: "read"},
		op.Route{Path: "telemetry.coverage", Effect: "read", Flags: "batch dimension site-key device-key role limit cursor"},
		op.Route{Path: "telemetry.summary", Effect: "read", Required: "metric", Flags: "batch compare metric port site-key role limit cursor"},
		op.Route{Path: "duty", Effect: "read", Flags: "priority port rule category detail changes decisions silenced include-silenced severity exclude-rule batch limit cursor"},
		op.Route{Path: "diagnose", Effect: "read", Operands: "target", Flags: "device port to symptom site scope vrf vlan compare batch limit"},
	)
	for _, read := range reads {
		cmd, _, _ := root.Find(strings.Split(read.Path, "."))
		read.Effect = "read"
		if read.Path != "device" && read.Path != "report" {
			read.Flags += " sort desc-order limit"
		}
		if cmd != nil && cmd.Flag("live") != nil {
			for _, mode := range []string{"live", "collect"} {
				fresh := read
				fresh.Action, fresh.Effect, fresh.Fixed = mode, "collect", []string{"--" + mode}
				fresh.Flags += " verbose"
				if mode == "collect" {
					fresh.Flags += " max-age"
				}
				items = append(items, fresh)
			}
		}
		read.Flags += " batch"
		items = append(items, read)
		switch read.Path {
		case "report", "topology", "discover":
			export := read
			export.Action, export.Effect, export.Fixed = "export", "plan", []string{"--offline"}
			items = append(items, export)
		}
	}
	items = append(items, catalogRoutes()...)
	for i := range items {
		if cmd, _, err := root.Find(strings.Split(items[i].Path, ".")); err == nil && cmd.Flag("offset") != nil {
			items[i].Flags += " offset"
		}
	}
	return items
}

func serviceRoutes(bound bool) []op.Route {
	watch := op.Route{Path: "watch", Effect: "watch", Flags: "every once all dimension"}
	if bound {
		watch.Flags = "every rounds all dimension"
		watch.Fixed = []string{"--rounds=1"}
	}
	return []op.Route{
		watch,
		{Path: "collect", Effect: "collect", Flags: "max-age dry-run native-only all dimension"},
		{Path: "collect", Action: "preview", Effect: "read", Flags: "native-only all dimension max-age", Fixed: []string{"--dry-run"}},
		{Path: "cache.import", Effect: "collect"}, {Path: "cache.import", Action: "preview", Effect: "read", Fixed: []string{"--dry-run"}},
		{Path: "cache.status", Effect: "read", Flags: "collection batch"},
		{Path: "ledger.build", Effect: "collect", Flags: "snapshot config-snapshot", Required: "snapshot", Fixed: []string{"--offline"}},
		{Path: "ledger.backfill", Effect: "collect", Fixed: []string{"--offline"}},
		{Path: "ledger.list", Effect: "read", Flags: "archive from to limit sort desc-order"},
		{Path: "ledger.prune", Effect: "operator_cli"}, {Path: "ledger.prune", Action: "preview", Effect: "read", Fixed: []string{"--dry-run"}},
		{Path: "snapshot.list", Effect: "read"}, {Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "settings.show", Effect: "read"}, {Path: "settings.validate", Effect: "read"},
		{Path: "settings.import", Effect: "operator_cli", Flags: "replace"}, {Path: "settings.import", Action: "preview", Effect: "read", Flags: "replace", Fixed: []string{"--dry-run"}},
	}
}

func catalogRoutes() []op.Route {
	items := []op.Route{
		{Path: "inventory.list", Effect: "read", Flags: "disabled sort desc-order limit"}, {Path: "inventory.show", Effect: "read", Operands: "target"},
		{Path: "inventory.sync", Effect: "operator_cli"}, {Path: "inventory.restore", Effect: "operator_cli"},
	}
	for _, group := range []struct{ path, flags string }{
		{"inventory", "id labels model name platform role site vendor version"},
		{"network.scope", "account fabric kind name provider region site vpc vrf"},
		{"network.subnet", "cidr cloud-id gateway interface name node scope vlan vni"},
		{"topology.node", "account kind mgmt name provider region scope vpc"},
		{"topology.link", "from from-port kind scope to to-port"},
	} {
		if group.path != "inventory" {
			flags := "at sort desc-order limit"
			if group.path == "network.subnet" {
				flags += " scope"
			}
			items = append(items, op.Route{Path: group.path + ".list", Effect: "read", Flags: flags}, op.Route{Path: group.path + ".show", Effect: "read", Operands: "target", Flags: flags})
		}
		update := group.flags
		if group.path == "inventory" {
			update += " inherit"
		}
		items = append(items, op.Route{Path: group.path + ".add", Effect: "operator_cli", Flags: group.flags}, op.Route{Path: group.path + ".update", Effect: "operator_cli", Flags: update}, op.Route{Path: group.path + ".remove", Effect: "operator_cli"})
	}
	return items
}
