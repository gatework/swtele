package cli

import (
	"context"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/environment"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func publishCollection(ctx context.Context, root, name string, c environment.Collection, spool *environment.CaptureSpool, run *workflow.CollectResult) error {
	return environment.PublishStream(ctx, root, name, c, spool.Members(ctx, run.Receipts, func(member *environment.Member) {
		if member.Receipt.Stored && run.View != nil {
			d := run.View.Ledger.ByMgmt(member.Device.Mgmt)
			member.Locations = collectionLocations(c.ID, member, d)
		}
	}))
}

// Emit local forwarding observations only for dimensions attested by this round.
// Inherited observations remain associated with their original collection.
func collectionLocations(id string, m *environment.Member, d *swtele.Device) []environment.Location {
	if !d.SameObservation(m.Receipt.Device) {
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
