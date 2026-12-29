// Package workflow holds the use cases of swtele: import captures into a
// ledger batch, load batches, locate endpoints, assess risks. It reaches
// the outside world only through the ports defined here.
package workflow

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
	"github.com/gatework/swtele/topology"
)

// QueryDimensions intersects a query's requirements with this platform's profile.
// For an unknown platform, use the named request or the dimensions present.
func (a *App) QueryDimensions(d *swtele.Device, requested []evidence.Dimension) []evidence.Dimension {
	var supported []evidence.Dimension
	switch {
	case a.Refresher != nil:
		supported = a.Refresher.Dimensions(d.Identity.Platform)
	case a.Dimensions != nil:
		supported = a.Dimensions(d.Identity.Platform)
	}
	if len(supported) == 0 {
		supported = d.Coverage.Dimensions()
	}
	if len(requested) == 0 {
		return supported
	}
	return slices.DeleteFunc(slices.Clone(supported), func(dim evidence.Dimension) bool { return !slices.Contains(requested, dim) })
}

// ErrNoCollector reports online collection without its configuration.
var ErrNoCollector = errors.New("workflow: online collection is not configured")

// App wires the ports.
type App struct {
	// DimensionTTL caps opt-in reuse without changing forced collection.
	DimensionTTL map[evidence.Dimension]time.Duration
	// CommitCollection durably publishes validated evidence before the file projection.
	// Only the per-invocation copy may bind this callback.
	CommitCollection func(context.Context, *ledger.Manifest, []*swtele.Device) error
	// StageInputs optionally streams raw inputs to private storage until publication.
	StageInputs func(context.Context) (InputStage, error)
	// ManagedAddresses distinguishes retired inventory members from standalone observations.
	ManagedAddresses map[netip.Addr]bool
	// FreezeExternal receives exactly the decoded members before publication.
	// The persistent manifest index is created later by the ledger store.
	FreezeExternal func(context.Context, *ledger.Manifest, map[netip.Addr]device.Device) error
	// PublishedPolicy freezes the effective risk policy alongside the ledger evidence.
	PublishedPolicy    []byte
	PublishedLifecycle []byte
	// PruneFiles verifies archival before automatic file retention.
	PruneFiles       func(context.Context, int) (int, error)
	ProjectEndpoints func(context.Context, *View) ([]locate.Sighting, error)
	ArchivePublished func(context.Context, *View, []locate.Sighting) error
	Ledgers          Ledgers
	History          History
	// Keep is how long an endpoint unseen stays in the history.
	Keep time.Duration
	// Retain is how many batches to keep (0 keeps all).
	Retain     int
	Dimensions func(string) []evidence.Dimension
	Decoder    Decoder
	Inventory  Inventory
	Collector  Collector
	// Refresher collects some dimensions again, nil without online
	// collection; OpenSource reopens a batch's import source by name.
	Refresher  Refresher
	OpenSource func(name string) (Source, error)
	Now        func() time.Time
}

// ImportResult summarizes an import.
type ImportResult struct {
	Manifest ledger.Manifest `json:"manifest"`
	Decoded  int             `json:"decoded"`
	// Configured counts devices whose configuration was overlaid.
	Configured int      `json:"configured"`
	Failed     []string `json:"failed,omitempty"`
	// Unsupported lists hosts of platforms without a decoder yet.
	Unsupported []string `json:"unsupported,omitempty"`
	// Endpoints is how many endpoints were placed on an access port, and
	// Moves those that changed port since the previous batch.
	Endpoints int           `json:"endpoints"`
	Moves     []locate.Move `json:"moves,omitempty"`
}

// Build publishes the exact admitted membership and the IDs of its source snapshots.
func (a *App) Build(ctx context.Context, src Source, cfg Configs, sel device.Selector, m ledger.Manifest) (ImportResult, error) {
	expected, err := a.latest(ctx)
	if err != nil {
		return ImportResult{}, err
	}
	hosts, err := src.Hosts(ctx)
	if err != nil {
		return ImportResult{}, err
	}
	m.Source = src.Name()
	results, err := a.decodeSnapshot(ctx, src, cfg, hosts, sel)
	if err != nil {
		return ImportResult{}, err
	}
	for _, r := range results {
		m.SourceHosts = append(m.SourceHosts, r.host.String())
		if r.err == nil && (r.partial || incompleteObservation(r.dev.Coverage)) {
			m.Partial = append(m.Partial, r.host.String())
		}
	}
	out, err := a.publish(ctx, expected, m, results, nil, nil)
	return out.ImportResult, err
}

// Changes compares two batches ("" for the latest and the one before it).
func (a *App) Changes(ctx context.Context, from, to string, kinds []delta.Kind, sel device.Selector) (delta.Comparison, error) {
	if to == "" {
		var err error
		to, err = a.Ledgers.Latest(ctx)
		if err != nil {
			return delta.Comparison{}, err
		}
	}
	cm, err := a.Ledgers.Manifest(ctx, to)
	if err != nil {
		return delta.Comparison{}, err
	}
	if from == "" {
		from, err = a.previousBatch(ctx, cm)
		if err != nil {
			return delta.Comparison{}, err
		}
		if from == "" {
			return delta.Comparison{To: to}, ErrNoPrevious
		}
	}
	var selection *ledger.Selection
	var hosts map[string]bool
	if !sel.Empty() {
		pm, err := a.Ledgers.Manifest(ctx, from)
		if err != nil {
			return delta.Comparison{}, err
		}
		filter := ledger.Selection{Selectors: []device.Selector{sel}}
		hosts = cm.SelectedHosts(filter)
		maps.Copy(hosts, pm.SelectedHosts(filter))
		if len(hosts) == 0 {
			return delta.Comparison{}, ledger.ErrNoDevice
		}
		selection = &ledger.Selection{Hosts: hosts}
	}
	prev, pm, err := a.load(ctx, from, selection)
	if err != nil {
		return delta.Comparison{}, err
	}
	cur, cm, err := a.load(ctx, to, selection)
	if err != nil {
		return delta.Comparison{}, err
	}
	return delta.Compare(delta.Batch{Ledger: prev, Manifest: pm}, delta.Batch{Ledger: cur, Manifest: cm}, kinds, hosts), nil
}

// Snapshots returns the metrics snapshots of the last n batches up to
// and including batch ("" for the latest), oldest first. A batch without
// a snapshot derives metrics from its retained observations.
func (a *App) Snapshots(ctx context.Context, batch string, n int) ([]metrics.Snapshot, error) {
	return a.SelectedSnapshots(ctx, batch, n, nil)
}

// SelectedSnapshots reads samples for the selected management addresses.
func (a *App) SelectedSnapshots(ctx context.Context, batch string, n int, hosts map[string]bool) ([]metrics.Snapshot, error) {
	out, err := a.Ledgers.SelectedMetricsWindow(ctx, batch, n, ledger.Selection{Hosts: hosts})
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	return out.Snapshots, nil
}

// ErrNoPrevious reports a comparison without an earlier batch.
var ErrNoPrevious = errors.New("workflow: no previous batch")

// ErrUnsupported is what a Decoder returns for a platform it cannot
// decode; Build lists those hosts separately.
var ErrUnsupported = errors.New("workflow: unsupported platform")

// ErrNoCaptures reports a source without any decodable capture.
var ErrNoCaptures = errors.New("workflow: no decodable capture")

// Open loads batch ("" for the latest) with its topology. withPrev also
// loads the batch before it, for growth checks.
func (a *App) Open(ctx context.Context, batch string, withPrev bool) (*View, error) {
	return a.open(ctx, batch, withPrev, nil)
}

// OpenSelected reads the observations needed for this query.
func (a *App) OpenSelected(ctx context.Context, batch string, withPrev bool, sel ledger.Selection) (*View, error) {
	return a.open(ctx, batch, withPrev, &sel)
}

// PreviousView prepares the previous assessment with its own baseline.
func (a *App) PreviousView(ctx context.Context, v *View) (*View, error) {
	if v.previous == nil {
		return nil, ErrNoPrevious
	}
	prev := *v.previous
	if prev.Graph == nil {
		prev.Graph = topology.Build(prev.Ledger)
	}
	if !prev.withPrev {
		if err := a.loadPrevious(ctx, &prev); err != nil {
			return nil, err
		}
	}
	return &prev, nil
}

// CollectionBase opens the latest ledger or an empty first batch.
func (a *App) CollectionBase(ctx context.Context, withPrev bool) (*View, error) {
	v, err := a.Open(ctx, "", withPrev)
	if !errors.Is(err, ledger.ErrNoBatch) {
		return v, err
	}
	l := ledger.New("", a.now().UTC(), nil)
	return &View{Ledger: l, Graph: topology.Build(l), withPrev: withPrev}, nil
}

func (a *App) load(ctx context.Context, batch string, sel *ledger.Selection) (*ledger.Ledger, ledger.Manifest, error) {
	if sel != nil {
		return a.Ledgers.LoadSelected(ctx, batch, *sel)
	}
	return a.Ledgers.Load(ctx, batch)
}

func (a *App) open(ctx context.Context, batch string, withPrev bool, sel *ledger.Selection) (*View, error) {
	latest := batch
	if batch != "" {
		var err error
		// A named observation is still readable when the pointer is damaged.
		// No writer can publish against that pointer until it is consistent.
		if latest, err = a.latest(ctx); err != nil && !errors.Is(err, ledger.ErrInconsistentLatest) {
			return nil, err
		}
	}
	l, m, err := a.load(ctx, batch, sel)
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	if batch == "" {
		latest = m.Batch
	}
	v := &View{Ledger: l, Manifest: m, Graph: topology.Build(l), latestAtOpen: latest}
	if sel != nil {
		v.selection = &ledger.Selection{Hosts: m.SelectedHosts(*sel), PeerHops: sel.PeerHops}
	}
	if withPrev {
		if err := a.loadPrevious(ctx, v); err != nil {
			return nil, err
		}
	}
	return v, nil
}

func (a *App) previousBatch(ctx context.Context, m ledger.Manifest) (string, error) {
	if m.Parent != "" {
		return m.Parent, nil
	}
	return a.Ledgers.PreviousContext(ctx, m.Batch)
}

// loadPrevious resolves the declared parent before using batch chronology.
func (a *App) loadPrevious(ctx context.Context, v *View) error {
	v.withPrev = true
	name, err := a.previousBatch(ctx, v.Manifest)
	if err != nil {
		return err
	}
	if name == "" {
		return nil
	}
	l, m, err := a.load(ctx, name, v.selection)
	if errors.Is(err, ledger.ErrNoBatch) || errors.Is(err, ledger.ErrRebuildRequired) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("workflow: %w", err)
	}
	v.Prev, v.previous = l, &View{Ledger: l, Manifest: m, selection: v.selection}
	return nil
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}
