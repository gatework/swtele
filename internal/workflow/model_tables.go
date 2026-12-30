package workflow

import (
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// Keep replay authorization and telemetry discovery on the same list.
// A table can include more than one independently attested dimension.
var modelTables = []struct {
	name string
	dims []evidence.Dimension
}{
	{"interfaces", []evidence.Dimension{swtele.DimInterfaces}},
	{"counters", []evidence.Dimension{swtele.DimCounters}},
	{"rates", []evidence.Dimension{swtele.DimRates}},
	{"aggregates", []evidence.Dimension{swtele.DimAggregates}},
	{"mac", []evidence.Dimension{swtele.DimMAC}},
	{"arp", []evidence.Dimension{swtele.DimARP}},
	{"system", []evidence.Dimension{swtele.DimSystem, swtele.DimVersion}},
	{"resources", []evidence.Dimension{swtele.DimCPU, swtele.DimMemory}},
	{"clock", []evidence.Dimension{swtele.DimClock}},
	{"ntp", []evidence.Dimension{swtele.DimNTP}},
	{"environment", []evidence.Dimension{swtele.DimEnvironment}},
	{"optics", []evidence.Dimension{swtele.DimOptics}},
	{"neighbors", []evidence.Dimension{swtele.DimNeighbors}},
	{"routes", []evidence.Dimension{swtele.DimForwarding}},
	{"routing_peers", []evidence.Dimension{swtele.DimOSPF, swtele.DimBGP}},
}

// ModelTables lists the supported replay tables in discovery order.
func ModelTables() []string {
	names := make([]string, len(modelTables))
	for i, t := range modelTables {
		names[i] = t.name
	}
	return names
}

// ModelDimensions lists dimensions that can contribute rows to a replay table.
func ModelDimensions(table string) []evidence.Dimension {
	for _, t := range modelTables {
		if t.name == table {
			return slices.Clone(t.dims)
		}
	}
	return nil
}
