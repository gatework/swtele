package bootstrap

import (
	"slices"
	"sync"

	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

// Capabilities derives selectable runtime dimensions from actual driver plans.
// Configuration procedures and point lookups have separate scope and proofs.
func Capabilities() []collection.Capability {
	dims := allRuntimeDimensions()
	out := make([]collection.Capability, 0, len(dims))
	for _, id := range dims {
		c := collection.Capability{ID: id, SupportsLive: true}
		switch id {
		case swtele.DimRates, swtele.DimCounters, swtele.DimOptics, swtele.DimFlap:
			c.Requires = []evidence.Dimension{swtele.DimInterfaces}
		}
		out = append(out, c)
	}
	return out
}

var allRuntimeDimensions = sync.OnceValue(func() []evidence.Dimension {
	var dims []evidence.Dimension
	for _, platform := range vendors.Platforms() {
		dims = append(dims, vendors.ProfileDimensions(platform, true)...)
	}
	slices.Sort(dims)
	return slices.Compact(dims)
})
