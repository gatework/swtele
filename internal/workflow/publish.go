package workflow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

func (a *App) latest(ctx context.Context) (string, error) {
	name, err := a.Ledgers.Latest(ctx)
	if errors.Is(err, ledger.ErrNoBatch) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("workflow: %w", err)
	}
	return name, nil
}

// Collect replaces the devices with usable answers in this round. Other
// devices of the latest batch remain available for fleet-wide analysis.
// A BatchCommittedError identifies a published batch even if cleanup fails.
func (a *App) Collect(ctx context.Context, selection device.Selector, cfg Configs, events CollectionEvents) (cr CollectResult, result ImportResult, err error) {
	if a.Collector == nil {
		return CollectResult{}, ImportResult{}, ErrNoCollector
	}
	expected, err := a.latest(ctx)
	if err != nil {
		return CollectResult{}, ImportResult{}, err
	}
	var previous *ledger.Ledger
	var parent *View
	m := ledger.Manifest{Source: a.Collector.Source().Name(), Parent: expected, Refreshed: &ledger.Refreshed{}}
	if expected != "" {
		if parent, err = a.loadPublicationBase(ctx, expected); err != nil {
			return CollectResult{}, ImportResult{}, err
		}
		previous, m.Source = parent.Ledger, parent.Manifest.Source
	}
	publication := collectionBatch{app: a, previous: previous, cfg: cfg}
	if a.StageInputs != nil {
		publication.stage, err = a.StageInputs(ctx)
		if err != nil {
			return CollectResult{}, ImportResult{}, err
		}
		defer func() { err = publication.closeStage(result.Manifest.Batch, err) }()
	}
	events.Consume = func(c capture.Capture, rc *cache.Receipt, n NativeBackup, load BackupReader) error {
		return publication.consume(ctx, c, rc, &n, load)
	}
	cr, err = a.Collector.Collect(ctx, selection, previous, events)
	if err != nil {
		return cr, ImportResult{}, fmt.Errorf("workflow: %w", err)
	}
	m.Failed = slices.Clone(cr.Failed)
	m.Unsupported = slices.Clone(cr.Unsupported)
	m.Receipts = cr.Receipts
	if err := publication.consumeRemaining(ctx, &cr); err != nil {
		return cr, ImportResult{}, err
	}
	cr.Captures = nil
	cr.Partial = append(cr.Partial, publication.partial...)
	slices.Sort(cr.Partial)
	cr.Partial = slices.Compact(cr.Partial)
	m.Partial = slices.Clone(cr.Partial)
	ir, err := publication.publish(ctx, expected, m, parent)
	cr.View, cr.Collected = ir.view, ir.Decoded
	if ir.Manifest.Batch != "" {
		cr.BackedUp = publication.backedUp
	}
	if cr.View != nil && parent != nil {
		cr.View = cr.View.WithPrevious(parent)
	}
	cr.Failed = slices.Concat(ir.Failed, ir.Unsupported)
	slices.Sort(cr.Failed)
	return cr, ir.ImportResult, err
}

type collectionBatch struct {
	backedUp int
	app      *App
	previous *ledger.Ledger
	cfg      Configs
	stage    InputStage
	results  []decoded
	partial  []string
	inputs   []capture.Capture
}

func (pub *collectionBatch) publish(ctx context.Context, expected string, m ledger.Manifest, parent *View) (publishedBatch, error) {
	if pub.stage != nil {
		return pub.app.publishWith(ctx, expected, m, pub.results, parent, pub.stage.Publish)
	}
	return pub.app.publish(ctx, expected, m, pub.results, pub.inputs, parent)
}

// publishWith marks post-commit failures. Mark a cleanup-only failure too
// so callers can distinguish a published batch from an unsuccessful attempt.
func (pub *collectionBatch) closeStage(batch string, cause error) error {
	err := pub.stage.Close()
	if err == nil {
		return cause
	}
	err = fmt.Errorf("workflow: close input stage: %w", err)
	if cause != nil {
		return errors.Join(cause, err)
	}
	if batch != "" {
		return &BatchCommittedError{Batch: batch, Err: err}
	}
	return err
}

func (pub *collectionBatch) consumeRemaining(ctx context.Context, cr *CollectResult) error {
	rcByHost := receiptIndex(cr.Receipts)
	for _, fresh := range cr.Captures {
		var native *NativeBackup
		if n, ok := cr.Backups[fresh.Host]; ok {
			native = &n
		}
		if err := pub.consume(ctx, fresh, rcByHost[fresh.Host], native, cr.BackupText); err != nil {
			return err
		}
	}
	return nil
}

func (pub *collectionBatch) consume(ctx context.Context, fresh capture.Capture, rc *cache.Receipt, native *NativeBackup, load BackupReader) error {
	c := onlineInput(capture.Capture{}, fresh)
	var old *swtele.Device
	if pub.previous != nil {
		old = pub.previous.ByMgmt(c.Host)
	}
	inputConfig, identity := pub.cfg, old
	if native != nil {
		if old != nil {
			identity = &swtele.Device{Identity: old.Identity}
		}
		// A runtime-only round must be replayable without a previous
		// configuration backup or an external configuration directory.
		if native.NotRequested || native.Backup != nil {
			inputConfig = nil
		}
	}
	r := pub.app.decodeCapture(ctx, c, inputConfig, identity)
	if r.err == nil && !admitsCapture(rc, r.dev) {
		r.err = ErrNoCaptures
	}
	if native != nil && !native.NotRequested && r.err == nil {
		r.partial = pub.app.applyNativeBackup(ctx, r.dev, *native, load) || r.partial
	}
	if r.err == nil && !observed(r.dev, nil) {
		r.err = ErrNoCaptures
	}
	pub.results = append(pub.results, r)
	if r.err != nil {
		if rc != nil && (ledger.IdentityConflict(*rc) || ledger.CaptureConflict(c)) {
			rc.Failure = failure.CodeDrifted
		} else if rc != nil && rc.Failure == "" {
			rc.Failure = failure.CodeIncomplete
		}
		return nil
	}
	if (rc != nil && !parsedReceipt(rc, r.dev)) || r.partial || incompleteRouting(r.dev) {
		pub.partial = append(pub.partial, c.Host.String())
	}
	retainForwarding(r.dev, old, r.dev, rc)
	if native != nil && r.dev.Backup != nil {
		pub.backedUp++
	}
	if pub.stage != nil {
		return pub.stage.Put(ctx, c)
	}
	pub.inputs = append(pub.inputs, c)
	return nil
}

// BatchCommittedError identifies a visible batch whose post-publication work failed.
type BatchCommittedError struct {
	Batch string
	Err   error
}

func (e *BatchCommittedError) Error() string {
	return fmt.Sprintf("workflow: batch %s committed: %v", e.Batch, e.Err)
}

func (e *BatchCommittedError) Unwrap() error { return e.Err }

type publishedBatch struct {
	ImportResult
	view *View
}

// publish is the common boundary for decoded results, batch publication,
// retention and the history of newly observed attachments.
func (a *App) publish(ctx context.Context, expected string, m ledger.Manifest, results []decoded, inputs []capture.Capture, parent *View) (publishedBatch, error) {
	return a.publishWith(ctx, expected, m, results, parent, func(ctx context.Context, expected string, m ledger.Manifest, devs []*swtele.Device) (ledger.Manifest, error) {
		return a.Ledgers.Publish(ctx, expected, m, devs, inputs)
	})
}

func (a *App) publishWith(ctx context.Context, expected string, m ledger.Manifest, results []decoded, parent *View, write func(context.Context, string, ledger.Manifest, []*swtele.Device) (ledger.Manifest, error)) (publishedBatch, error) {
	out := publishedBatch{Failed: m.Failed, Unsupported: m.Unsupported}
	devs := make([]*swtele.Device, 0, len(results))
	m.Inputs = make(map[string]evidence.Digest, len(results))
	for _, r := range results {
		host := r.host.String()
		switch {
		case errors.Is(r.err, ErrUnsupported):
			out.Unsupported = append(out.Unsupported, host)
		case r.err != nil:
			out.Failed = append(out.Failed, host)
		default:
			devs = append(devs, r.dev)
			m.Inputs[host] = r.input
			if r.dev.Config != nil {
				out.Configured++
			}
		}
	}
	out.Decoded = len(devs)
	slices.Sort(out.Failed)
	slices.Sort(out.Unsupported)
	if err := ctx.Err(); err != nil {
		return out, fmt.Errorf("workflow: %w", err)
	}
	if len(devs) == 0 {
		return out, ErrNoCaptures
	}
	m.Unsupported = slices.Clone(out.Unsupported)
	m.At, m.Failed = a.now().UTC(), out.Failed
	if m.Refreshed != nil {
		m.Failed = slices.Concat(m.Failed, out.Unsupported)
	}
	if err := a.preparePublication(ctx, expected, &m, devs); err != nil {
		return out, err
	}
	parent, err := a.publicationParent(ctx, &m, parent)
	if err != nil {
		return out, err
	}
	if a.CommitCollection != nil {
		if err := a.CommitCollection(ctx, &m, devs); err != nil {
			return out, fmt.Errorf("workflow: commit collection: %w", err)
		}
	}
	published, err := write(ctx, expected, m, devs)
	if err != nil && published.Batch == "" {
		return out, fmt.Errorf("workflow: %w", err)
	}
	out.Manifest = published
	evidence.Published(ctx, "swtele", "ledger_batch", published.Batch)
	if published.Refreshed != nil || a.History != nil || a.ArchivePublished != nil {
		out.view = publishedView(published, parent, devs)
	}
	if err == nil {
		err = a.projectPublished(ctx, &out, parent)
	}
	if err == nil {
		_, err = a.prune(ctx)
	}
	if err != nil {
		return out, &BatchCommittedError{Batch: published.Batch, Err: err}
	}
	return out, nil
}

// Both projections consume the same scoped evidence, including ambiguous
// observations that interrupt a sequence of verified endpoint moves.
func (a *App) projectPublished(ctx context.Context, out *publishedBatch, parent *View) error {
	if a.ArchivePublished == nil && a.History == nil {
		return nil
	}
	var rows []locate.Sighting
	var err error
	if a.ProjectEndpoints != nil {
		rows, err = a.ProjectEndpoints(ctx, out.view)
		if err != nil {
			return fmt.Errorf("workflow: project endpoints: %w", err)
		}
	} else {
		round := out.Manifest.Round()
		for _, x := range out.view.Sightings(out.view.LocationOptions()) {
			d := out.view.Ledger.Device(x.Mgmt)
			if d != nil && round.Status(d, swtele.DimMAC).Complete() && !x.ObservedAt.IsZero() {
				rows = append(rows, x)
			}
		}
	}
	if a.ArchivePublished != nil {
		err = a.ArchivePublished(ctx, out.view.WithPrevious(parent), rows)
	}
	if a.History != nil {
		for _, s := range rows {
			if s.Confidence == locate.Exact || s.Confidence == locate.Shared {
				out.Endpoints++
			}
		}
		var recordErr error
		out.Moves, recordErr = a.History.Record(ctx, out.Manifest, rows, a.Keep)
		err = errors.Join(err, recordErr)
	}
	return err
}

func (a *App) loadPublicationBase(ctx context.Context, batch string) (*View, error) {
	l, m, err := a.Ledgers.Load(ctx, batch)
	if err != nil {
		return nil, fmt.Errorf("workflow: load publication parent: %w", err)
	}
	return &View{Ledger: l, Manifest: m}, nil
}

// A query can refresh a scoped view. The archive and the sightings journal
// must retain the other devices from that exact publication as well.
func (a *App) completePublicationBase(ctx context.Context, parent *View) (*View, error) {
	if parent == nil || parent.Manifest.Batch == "" || parent.Ledger.Len() == len(parent.Manifest.Devices) {
		return parent, nil
	}
	return a.loadPublicationBase(ctx, parent.Manifest.Batch)
}

func (a *App) preparePublication(ctx context.Context, expected string, m *ledger.Manifest, devs []*swtele.Device) error {
	m.Unavailable = map[string]device.Device{}
	for _, h := range slices.Concat(m.Failed, m.Unsupported) {
		if ip, err := netip.ParseAddr(h); err == nil {
			m.Unavailable[h] = a.sourceIdentity(ip)
		}
	}
	m.Previous, m.AssessPolicy = expected, a.PublishedPolicy
	m.LifecyclePolicy = a.PublishedLifecycle
	if a.FreezeExternal != nil {
		selected := make(map[netip.Addr]device.Device, len(devs))
		for _, d := range devs {
			selected[d.Identity.Mgmt.Unmap()] = d.Identity.Clone()
		}
		if err := a.FreezeExternal(ctx, m, selected); err != nil {
			return fmt.Errorf("workflow: freeze external observations: %w", err)
		}
	}
	return nil
}

func (a *App) prune(ctx context.Context) (int, error) {
	if a.PruneFiles != nil {
		return a.PruneFiles(ctx, a.Retain)
	}
	return a.Ledgers.Prune(ctx, a.Retain)
}

// publishedView uses the exact parent already loaded by the caller. History
// and the refreshing command can finish even if a later writer prunes this batch.
func publishedView(m ledger.Manifest, parent *View, devs []*swtele.Device) *View {
	if parent != nil {
		for _, d := range parent.Ledger.Devices() {
			host := d.Identity.Mgmt.String()
			_, retired := slices.BinarySearch(m.Refreshed.Retired, host)
			if _, replaced := slices.BinarySearch(m.Refreshed.Hosts, host); replaced || retired {
				continue
			}
			devs = append(devs, d)
		}
	}
	l := ledger.New(m.Batch, m.At, devs)
	return &View{Manifest: m, Ledger: l, Graph: topology.Build(l), latestAtOpen: m.Batch}
}

// observed tests only the dimensions supplied by this round's replies.
func observed(d *swtele.Device, dims []evidence.Dimension) bool {
	if len(dims) == 0 {
		dims = d.Coverage.Dimensions()
	}
	return slices.ContainsFunc(dims, func(dim evidence.Dimension) bool {
		// A rejected point lookup still identifies which prior answer it supersedes.
		return dim == swtele.DimRouteLookups && len(d.L3.Lookups) > 0 || dim != swtele.DimConfig && d.Coverage.Status(dim).Usable()
	})
}

func (a *App) publicationParent(ctx context.Context, m *ledger.Manifest, parent *View) (*View, error) {
	parent, err := a.completePublicationBase(ctx, parent)
	if err != nil || parent == nil || m.Refreshed == nil {
		return parent, err
	}
	for _, old := range parent.Ledger.Devices() {
		if a.superseded(old) {
			m.Refreshed.Retired = append(m.Refreshed.Retired, old.Identity.Mgmt.String())
		}
	}
	slices.Sort(m.Refreshed.Retired)
	return parent, nil
}
