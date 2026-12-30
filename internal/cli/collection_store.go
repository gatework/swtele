package cli

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// Only the management address is needed to attach this round's locations.
// Leave building the forwarding, neighbor and interface indexes to the ledger.
func locationProjector(id string, m ledger.Manifest, devs []*swtele.Device) func(*environment.Member) {
	byHost := make(map[netip.Addr]*swtele.Device, len(devs))
	// Hosts are normally filled by the file publisher after this transaction.
	m.Refreshed = nil
	m.Devices = make([]string, 0, len(devs))
	for _, d := range devs {
		if h := d.Identity.Mgmt; h.IsValid() {
			byHost[h.Unmap()] = d
			m.Devices = append(m.Devices, h.String())
		}
	}
	round := m.Round()
	return func(member *environment.Member) {
		h := member.Device.Mgmt
		if d := byHost[h.Unmap()]; d != nil && round.HostGap(h.String()) == "" {
			member.Locations = collectionLocations(id, member, d)
		}
	}
}

func publishCollection(ctx context.Context, root, name string, c environment.Collection, spool *environment.CaptureSpool, m *ledger.Manifest, devs []*swtele.Device) error {
	members := spool.Members(ctx, m.Receipts, locationProjector(c.ID, *m, devs))
	// A failure before preparing a ledger can still leave usable original
	// evidence in finish. Protect it even if no device has yet been decoded.
	// A completely unavailable round has no projection to retain.
	if len(devs) > 0 || slices.ContainsFunc(m.Receipts, func(r cache.Receipt) bool { return r.Source.Available() }) {
		c.CommitHolds = bootstrap.PendingHolds(c.ID, *m)
	}
	if err := environment.PublishStream(bootstrap.VersionContext(ctx), root, name, c, members); err != nil {
		return err
	}
	// Keep the immutable ledger's earlier receipts independent of this copy.
	m.Receipts = slices.Clone(m.Receipts)
	for i := range m.Receipts {
		m.Receipts[i].BatchStored = true
	}
	return nil
}

// Emit local forwarding observations only for dimensions attested by this round.
// Inherited observations remain associated with their original collection.
func collectionLocations(id string, m *environment.Member, d *swtele.Device) []environment.Location {
	if ledger.IdentityConflict(m.Receipt) || !d.SameObservation(m.Receipt.Device) {
		return nil
	}
	var rows []environment.Location
	for _, dim := range m.Receipt.Dimensions {
		if dim.Dimension != swtele.DimMAC && dim.Dimension != swtele.DimARP {
			continue
		}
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
				loc.VLAN = locationVLAN(e.VLAN)
				loc.Subject, loc.Kind, loc.Location = e.MAC.String(), "mac_forwarding_port", e.Port
				rows = append(rows, loc)
			}
		case swtele.DimARP:
			for _, e := range d.L3.ARP {
				if e.Incomplete || !e.IP.IsValid() || e.MAC.IsZero() {
					continue
				}
				loc.VLAN, loc.VRF = locationVLAN(e.VLAN), e.VRF
				loc.Subject, loc.Kind, loc.Location = e.IP.String(), "arp_binding", e.MAC.String()
				rows = append(rows, loc)
			}
		}
	}
	return rows
}

func locationVLAN(id int) int {
	if id < 1 || id > 4094 {
		return 0
	}
	return id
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

// publication owns this invocation's spool and commits once. A failed ledger
// projection must not trigger a second transaction or another device call.
type publication struct {
	root, name string
	c          environment.Collection
	spool      environment.CaptureSpool
	now        func() time.Time
	attempted  bool
	id         string
}

func (a *app) bindPublication(ctx context.Context, r *bootstrap.Resources, app *workflow.App, events *workflow.CollectionEvents) *publication {
	layout := nboot.Env{App: "swtele", Home: a.env.Home, Environ: a.env.Environ}
	name := layout.EnvironmentName(r.Environment)
	p := &publication{root: layout.DatabaseTarget(name), name: name, c: environment.NewCollection("swtele", a.env.Now()),
		spool: environment.NewCaptureSpool(layout.TempDir(name)), now: a.env.Now}
	if p.root != "" {
		events.Observe = func(c capture.Capture) error { return p.spool.Put(ctx, c) }
		app.CommitCollection = p.commit
	}
	return p
}

func (p *publication) commit(ctx context.Context, m *ledger.Manifest, devs []*swtele.Device) error {
	if len(m.Receipts) == 0 {
		return nil
	}
	p.attempted = true
	p.c.Finished = p.now()
	projection := *m
	tracked, committed := evidence.TrackCollection(ctx, "swtele")
	err := publishCollection(tracked, p.root, p.name, p.c, &p.spool, &projection, devs)
	p.id = committed()
	if p.id != "" {
		m.CollectionID = p.id
		m.Receipts = projection.Receipts
	}
	return err
}

func (p *publication) finish(ctx context.Context, batch string, run *workflow.CollectResult) error {
	var err error
	if p.root != "" && !p.attempted && slices.ContainsFunc(run.Receipts, func(r cache.Receipt) bool { return r.Source != cache.SourceReused }) {
		// Even a fully failed attempt is evidence. It has no derived ledger.
		persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		err = collectionError(batch, "保存采集记录", p.commit(persist, &ledger.Manifest{Receipts: run.Receipts}, nil))
	}
	run.CollectionID = p.id
	if p.id != "" {
		for i := range run.Receipts {
			run.Receipts[i].BatchStored = true
		}
	}
	return errors.Join(err, collectionError(batch, "清理临时采集文件", p.spool.Close()))
}

func projectionStatus(id, batch string, err error) string {
	switch {
	case id == "" && batch == "":
		return "not_published"
	case batch == "":
		return "unavailable"
	case err != nil:
		return "incomplete"
	default:
		return "complete"
	}
}

// A ledger can inherit a device or dimension from another acquisition.
// Never point a reuse receipt at an unrelated parent collection.
func reusedCollection(m ledger.Manifest, selected []cache.Receipt) string {
	if m.CollectionID == "" || len(selected) == 0 {
		return ""
	}
	byKey := make(map[string][]cache.DimensionReceipt, len(m.Receipts))
	for _, r := range m.Receipts {
		byKey[r.DeviceKey()] = r.Dimensions
	}
	for _, r := range selected {
		dims := byKey[r.DeviceKey()]
		if len(dims) == 0 || len(r.Dimensions) == 0 || ledger.IdentityConflict(r) {
			return ""
		}
		for _, d := range r.Dimensions {
			if !slices.ContainsFunc(dims, func(prev cache.DimensionReceipt) bool {
				return workflow.SameObservation(prev, d)
			}) {
				return ""
			}
		}
	}
	return m.CollectionID
}
