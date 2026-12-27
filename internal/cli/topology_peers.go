package cli

import (
	"net/netip"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/ledger"
)

// A positional topology focus and port listings can use neighboring observations.
// Read advertised peers from the same environment's cache, leaving collection,
// live queries, explicit exclusions, and topology fleet filters within their scope.
func (a *app) portTopologySession(cmd *cobra.Command, args []string, previous bool, hops int) (*session, error) {
	s, err := a.session(cmd, args, previous)
	if err != nil || !s.runtime || !s.selected || a.refresh[cmd].live || cmd.Flags().Changed("exclude") ||
		(cmd.Name() == "topology" && cmd.Flags().Changed("select")) {
		return s, err
	}
	inventory := s.r.Inventory.All()
	if len(s.devs) == len(inventory) {
		return s, nil
	}
	// Use fleet-wide identity rules to find cache addresses. Inventory entries
	// participate only in lookup and never enter the observation graph.
	ids := make([]*swtele.Device, 0, len(inventory))
	for _, id := range inventory {
		ids = append(ids, &swtele.Device{Identity: id})
	}
	roster, _ := s.v.Ledger.Scope(ids, nil)
	tried := map[netip.Addr]bool{}
	for _, f := range a.freshness.Devices {
		tried[f.Device.Mgmt] = true
	}
	all, frontier := slices.Clone(s.devs), s.devs
	for range hops {
		targets := advertisedPeers(roster, frontier, tried)
		if len(targets) == 0 {
			break
		}
		peers, receipts, readErr := s.r.ReadRuntime(cmd.Context(), targets, dimsTopology, cache.ModeOffline, a.env.Now, "")
		if cmd.Context().Err() != nil {
			return nil, cmd.Context().Err()
		}
		if readErr != nil && len(receipts) == 0 {
			return nil, readErr
		}
		a.freshness.Devices = append(a.freshness.Devices, receipts...)
		frontier = slices.DeleteFunc(peers, func(d *swtele.Device) bool { return !d.Coverage.Status(swtele.DimNeighbors).Usable() })
		all = append(all, frontier...)
	}
	if len(all) > len(s.devs) {
		v := *s.v
		v.Ledger, v.Graph = runtimeTopology(v.Ledger.Batch, v.Ledger.At, all, inventory)
		s.setView(&v)
	}
	return s, nil
}

func advertisedPeers(roster *ledger.Ledger, observers []*swtele.Device, tried map[netip.Addr]bool) []device.Device {
	var targets []device.Device
	for _, d := range observers {
		for _, n := range d.Neighbors {
			peer := roster.Remote(n)
			if peer != nil && !tried[peer.Identity.Mgmt] && bootstrap.SupportsTelemetry(peer.Identity) {
				targets = append(targets, peer.Identity)
				tried[peer.Identity.Mgmt] = true
			}
		}
	}
	return targets
}
