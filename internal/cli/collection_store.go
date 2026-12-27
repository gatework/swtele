package cli

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func publishCollection(ctx context.Context, root, name string, c environment.Collection, spool *environment.CaptureSpool, run *workflow.CollectResult) error {
	var round ledger.Round
	if run.View != nil {
		round = run.View.Manifest.Round()
	}
	err := environment.PublishStream(ctx, root, name, c, spool.Members(ctx, run.Receipts, func(member *environment.Member) {
		if run.View != nil && round.HostGap(member.Device.Mgmt.String()) == "" {
			d := run.View.Ledger.ByMgmt(member.Device.Mgmt)
			member.Locations = collectionLocations(c.ID, member, d)
		}
	}))
	if err == nil {
		// The environment commits all members together, including failures.
		// Keep the immutable ledger's earlier receipts independent of this copy.
		run.Receipts = slices.Clone(run.Receipts)
		for i := range run.Receipts {
			run.Receipts[i].BatchStored = true
		}
	}
	return err
}

// Emit local forwarding observations only for dimensions attested by this round.
// Inherited observations remain associated with their original collection.
func collectionLocations(id string, m *environment.Member, d *swtele.Device) []environment.Location {
	if ledger.IdentityConflict(m.Receipt) || !d.SameObservation(m.Receipt.Device) {
		return nil
	}
	var rows []environment.Location
	for _, dim := range m.Receipt.Dimensions {
		if !dim.Status.Usable() || !d.Collected[dim.Dimension].Equal(dim.ObservedAt) || dim.ObservedAt.IsZero() {
			continue
		}
		ref := singleSource(id, m, dim)
		loc := environment.Location{DeviceKey: m.Receipt.DeviceKey(), ObservationID: ref, ObservedAt: dim.ObservedAt}
		switch dim.Dimension {
		case swtele.DimMAC:
			for _, e := range d.L2.MACs {
				if !e.OnPort() {
					continue
				}
				loc.Subject, loc.Kind, loc.Location = e.MAC.String(), "mac_forwarding_port", e.Port
				rows = append(rows, loc)
			}
		case swtele.DimARP:
			for _, e := range d.L3.ARP {
				if e.Incomplete || !e.IP.IsValid() || e.MAC.IsZero() {
					continue
				}
				loc.Subject, loc.Kind, loc.Location = e.IP.String(), "arp_binding", e.MAC.String()
				rows = append(rows, loc)
			}
		}
	}
	return rows
}

func singleSource(id string, m *environment.Member, dim cache.DimensionReceipt) string {
	// A dimension assembled from several commands has collection-level provenance.
	var refs []evidence.SourceRef
	for _, cmd := range dim.Commands {
		if cmd.Digest != "" && cmd.Failure == "" {
			refs = append(refs, evidence.SourceRef{Command: cmd.Command, Digest: cmd.Digest})
		}
	}
	return m.SourceObservation(id, refs)
}
