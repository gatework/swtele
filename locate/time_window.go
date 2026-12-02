package locate

import (
	"net/netip"

	"github.com/gatework/swtele"
)

// ObservationsFor resolves only matching endpoints while retaining the entire
// ledger as evidence for conflicts, shared ports and topology.
func (x *Locator) ObservationsFor(ip netip.Addr, mac swtele.MAC) []Sighting {
	return x.sightings(true, ip, mac)
}
