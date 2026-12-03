// Package workflow holds the use cases of swtele: import captures into a
// ledger batch, load batches, locate endpoints, assess risks. It reaches
// the outside world only through the ports defined here.
package workflow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/lifecycle"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

// Source yields captures, such as a snapshot directory.
type Source interface {
	Hosts(ctx context.Context) ([]netip.Addr, error)
	Load(ctx context.Context, host netip.Addr) (capture.Capture, error)
	Name() string
}

// Decoder turns a capture into the device model, and a configuration into
// its intent.
type Decoder interface {
	Decode(ctx context.Context, id device.Device, c capture.Capture) (*swtele.Device, error)
	Overlay(ctx context.Context, dev *swtele.Device, text string, at time.Time) error
}

// Configs yields configuration backups by management address.
type Configs interface {
	Config(ctx context.Context, host netip.Addr) (text string, at time.Time, ok bool, err error)
}

// Ledgers stores batches.
type Ledgers interface {
	// Publish checks expectedLatest, replaces or inherits devices as specified by
	// the manifest, and retains the verified online inputs in the raw cache.
	Publish(ctx context.Context, expectedLatest string, m ledger.Manifest, devs []*swtele.Device, inputs []capture.Capture) (ledger.Manifest, error)
	Load(ctx context.Context, batch string) (*ledger.Ledger, ledger.Manifest, error)
	LoadSelected(ctx context.Context, batch string, sel ledger.Selection) (*ledger.Ledger, ledger.Manifest, error)
	Previous(batch string) (string, error)
	PreviousContext(ctx context.Context, batch string) (string, error)
	Batches() ([]string, error)
	BatchesContext(ctx context.Context) ([]string, error)
	Latest(ctx context.Context) (string, error)
	Manifest(ctx context.Context, batch string) (ledger.Manifest, error)
	Prune(ctx context.Context, keep int) (int, error)
	// Metrics returns stored metrics or re-derives a missing sidecar from this batch.
	Metrics(ctx context.Context, batch string) (metrics.Snapshot, error)
	MetricsFor(ctx context.Context, batch string, hosts map[string]bool) (metrics.Snapshot, error)
	MetricsWindow(ctx context.Context, batch string, n int, hosts map[string]bool) ([]metrics.Snapshot, error)
}

// Inventory names the devices of a source: identity, platform, site.
// Hosts it does not know keep their address as identity.
type Inventory interface {
	ByAddr(host netip.Addr) (device.Device, bool)
}

// History keeps endpoint attachments across batches. Find and All return nil
// for an absent journal and a non-nil slice for a published one.
type History interface {
	Record(ctx context.Context, batch string, at time.Time, seen []locate.Sighting, keep time.Duration) ([]locate.Move, error)
	Find(ctx context.Context, ip, mac string) ([]locate.Record, error)
	All(ctx context.Context) ([]locate.Record, error)
}

// Collector returns captures from the selected devices in this invocation.
type Collector interface {
	Collect(ctx context.Context, selection device.Selector, parent *ledger.Ledger, events CollectionEvents) (CollectResult, error)
	Source() Source
}

// CollectionEvents observes the selected targets and the outcome of each
// device session before decoding and publishing the ledger.
type CollectionEvents struct {
	// Observe receives runtime and guarded configuration responses before a bounded group is released.
	Observe func(capture.Capture) error
	// Consume decodes each bounded group before the collector releases its raw captures.
	Consume func(capture.Capture, *cache.Receipt, NativeBackup, func(context.Context, evidence.Digest) (string, error)) error
	// Prepare gathers same-round producer observations for the selected inventory members.
	Prepare func(context.Context, []device.Device) error
	// StartedAt bounds inputs shared with an upstream producer in this collection.
	StartedAt   time.Time
	RoundInputs func(context.Context, device.Device) (capture.Capture, []cache.CommandReceipt, error)
	Targets     func(int)
	Started     func(netip.Addr)
	Finished    func(netip.Addr, bool)
}

// NativePlan describes one inventory member's ordered runtime and guarded configuration reads.
// Conditional entries identify the driver templates expanded only after current feature discovery.
type NativePlan struct {
	Commands             []string `json:"commands,omitempty"`
	ConfigCommands       []string `json:"config_commands,omitempty"`
	Conditional          []string `json:"conditional,omitempty"`
	PreviouslyApplicable []string `json:"previously_applicable,omitempty"`
}

// InputStage writes accepted raw inputs to a private generation as each device
// finishes; its publication participates in the same batch compare-and-swap.
type InputStage interface {
	Put(ctx context.Context, raw capture.Capture) error
	Publish(ctx context.Context, expected string, manifest ledger.Manifest, devices []*swtele.Device) (ledger.Manifest, error)
	Close() error
}

// NativeBackup identifies the result of this round's verified configuration read.
type NativeBackup struct {
	Backup  *swtele.ConfigurationBackup
	Failure failure.Code
}

// CollectResult summarizes a collection.
type CollectResult struct {
	CollectionID string `json:"collection_id,omitempty"`
	// BackedUp counts verified running configurations bound to published native devices.
	BackedUp int `json:"backed_up"`
	// View holds the published fleet and its pinned counter baseline.
	View        *View                                                  `json:"-"`
	Captures    []capture.Capture                                      `json:"-"`
	Backups     map[netip.Addr]NativeBackup                            `json:"-"`
	BackupText  func(context.Context, evidence.Digest) (string, error) `json:"-"`
	Unsupported []string                                               `json:"unsupported,omitempty"`
	Devices     int                                                    `json:"devices"`
	Collected   int                                                    `json:"collected"`
	Failed      []string                                               `json:"failed,omitempty"`
	Partial     []string                                               `json:"partial,omitempty"`
	Receipts    []cache.Receipt                                        `json:"receipts,omitempty"`
}

// StoredReceipt records the covered dimensions of an existing observation.
func StoredReceipt(d *swtele.Device, source cache.Source, dims []evidence.Dimension) cache.Receipt {
	r := cache.Receipt{Device: d.Identity, Source: source, Stored: true}
	if len(dims) == 0 {
		dims = d.Coverage.Dimensions()
	}
	for _, dim := range dims {
		observation := observationFrom(d.Acquisition[dim], source)
		observation.Dimension, observation.Status, observation.ObservedAt = dim, d.Coverage.Status(dim), d.Collected[dim]
		if len(observation.Commands) == 0 && (observation.Status == evidence.StatusNotRequested || observation.Status == evidence.StatusUnsupported) {
			observation.Source = cache.SourceUnavailable
		}
		r.Dimensions = append(r.Dimensions, observation)
	}
	return r
}

// parsedReceipt reconciles device command outcomes with the decoder's assessment
// of their contents. A CLI can reject a command even if its transport succeeded.
func parsedReceipt(r *cache.Receipt, d *swtele.Device) bool {
	complete := r.Failure == ""
	for i, dim := range r.Dimensions {
		if dim.Status == evidence.StatusUnsupported || dim.Status == evidence.StatusNotRequested && len(dim.Commands) == 0 {
			continue
		}
		status := d.ObserveAcquisition(dim)
		r.Dimensions[i].Status = status
		if !status.Complete() {
			complete = false
		}
	}
	if !complete && r.Failure == "" {
		r.Failure = failure.CodeIncomplete
	}
	return complete
}

func receiptIndex(receipts []cache.Receipt) map[netip.Addr]*cache.Receipt {
	index := make(map[netip.Addr]*cache.Receipt, len(receipts))
	for i, r := range receipts {
		index[r.Device.Mgmt] = &receipts[i]
	}
	return index
}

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
	// ManagedAddresses distinguishes retired inventory members from standalone observations.
	ManagedAddresses map[netip.Addr]bool
	// FreezeExternal stages external observations before the batch becomes visible.
	FreezeExternal func(context.Context, *ledger.Manifest) error
	// PublishedPolicy freezes the effective risk policy alongside the ledger evidence.
	PublishedPolicy []byte
	// PruneFiles verifies archival before automatic file retention.
	PruneFiles       func(context.Context, int) (int, error)
	ArchivePublished func(context.Context, *View) error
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
		if r.partial || incompleteRouting(r.dev) {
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
			return delta.Comparison{}, ErrNoDevice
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
	out, err := a.Ledgers.MetricsWindow(ctx, batch, n, hosts)
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	return out, nil
}

// ErrNoPrevious reports a comparison without an earlier batch.
var ErrNoPrevious = errors.New("workflow: no previous batch")

// View is a loaded batch with its derived topology, and the previous
// batch when there is one.
type View struct {
	Ledger    *ledger.Ledger
	Manifest  ledger.Manifest
	Graph     *topology.Graph
	Prev      *ledger.Ledger
	previous  *View
	withPrev  bool
	selection *ledger.Selection
	// latestAtOpen distinguishes a deliberately selected historical batch
	// from a view overtaken by another publisher during collection.
	latestAtOpen string
}

// ErrUnsupported is what a Decoder returns for a platform it cannot
// decode; Build lists those hosts separately.
var ErrUnsupported = errors.New("workflow: unsupported platform")

// ErrNoCaptures reports a source without any decodable capture.
var ErrNoCaptures = errors.New("workflow: no decodable capture")

// ErrNoDevice reports a device query that matches nothing.
var ErrNoDevice = errors.New("workflow: no such device")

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

// ComparisonBase returns the exact previously loaded view for publication projection.
func (v *View) ComparisonBase() *View { return v.previous }

// WithPrevious attaches the exact comparison batch to a transient query view.
func (v *View) WithPrevious(parent *View) *View {
	view := *v
	view.previous, view.withPrev = parent, parent != nil
	view.Prev = nil
	if parent != nil {
		view.Prev = parent.Ledger
	}
	return &view
}

// Device returns the device matching query.
func (v *View) Device(query string) (*swtele.Device, error) {
	if d := v.Ledger.Device(query); d != nil {
		return d, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrNoDevice, query)
}

// Locate answers endpoint queries.
func (v *View) Locate(query string, o locate.Options) locate.Location {
	return locate.New(v.Ledger, v.Graph, o).Locate(query)
}

// Sightings returns the endpoints located on access ports.
func (v *View) Sightings(o locate.Options) []locate.Sighting {
	return locate.New(v.Ledger, v.Graph, o).Sightings()
}

// Lifecycle judges the software of devs under p.
func (v *View) Lifecycle(p lifecycle.Policy, devs []*swtele.Device) map[*swtele.Device]lifecycle.Verdict {
	out := make(map[*swtele.Device]lifecycle.Verdict, len(devs))
	for _, d := range devs {
		id := d.Identity.Clone()
		id.Name = d.Name()
		id.Version = d.RunningVersion()
		id.Model = cmp.Or(d.System.Model, id.Model)
		out[d] = p.Evaluate(id, v.Ledger.At)
	}
	return out
}

// Trace returns the layer-2 path between two endpoints.
func (v *View) Trace(src, dst string, o locate.Options) path.Result {
	return path.New(v.Ledger, v.Graph, locate.New(v.Ledger, v.Graph, o)).Trace(src, dst)
}

// TraceLocations follows forwarding evidence between already resolved, scoped locations.
func (v *View) TraceLocations(src, dst locate.Location, o locate.Options) path.Result {
	return path.New(v.Ledger, v.Graph, locate.New(v.Ledger, v.Graph, o)).TraceLocations(src, dst)
}

// DeviceAssessment is the assessment of one device.
type DeviceAssessment struct {
	*check.Target
	Assessment assess.Assessment
	Lifecycle  lifecycle.Status
}

// Assess runs the risk catalog under policy over every device matching
// keep (nil keeps all).
func (v *View) Assess(ctx context.Context, policy assess.Policy, keep func(*swtele.Device) bool) ([]DeviceAssessment, error) {
	cat, err := check.Catalog()
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	eng, err := assess.NewEngine(cat, policy, assess.Options{})
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	current := observations(v)
	previous := observations(v.previous)
	var out []DeviceAssessment
	for _, d := range v.Ledger.Devices() {
		if keep != nil && !keep(d) || current.unavailable[d.Identity.Mgmt.String()] {
			continue
		}
		t := &check.Target{Ledger: v.Ledger, Graph: v.Graph, Device: d, Selected: keep, Observed: current.complete}
		if v.Prev != nil && !previous.unavailable[d.Identity.Mgmt.String()] {
			prior := v.Prev.ByMgmt(d.Identity.Mgmt)
			if prior.SameInventoryDevice(d.Identity) {
				t.Prev = prior
			}
			if t.Prev != nil && previous.receipts[d.Identity.Mgmt] != nil {
				p := *t.Prev
				p.Coverage = previous.coverage(&p)
				t.Prev = &p
			}
		}
		a, err := eng.Run(ctx, t, current.coverage(d))
		if err != nil {
			return nil, fmt.Errorf("workflow: assess %s: %w", d.Name(), err)
		}
		out = append(out, DeviceAssessment{Target: t, Assessment: a})
	}
	slices.SortFunc(out, func(a, b DeviceAssessment) int {
		return cmp.Or(cmp.Compare(b.Assessment.Highest(), a.Assessment.Highest()), cmp.Compare(len(b.Assessment.Findings), len(a.Assessment.Findings)))
	})
	return out, nil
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
		if latest, err = a.latest(ctx); err != nil {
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

type decoded struct {
	dev     *swtele.Device
	host    netip.Addr
	err     error
	input   evidence.Digest
	macAt   time.Time
	partial bool
}

func (a *App) sourceIdentity(addr netip.Addr) device.Device {
	if a.Inventory != nil {
		if d, ok := a.Inventory.ByAddr(addr); ok {
			return d
		}
	}
	return device.Device{ID: addr.String(), Mgmt: addr}
}

func (a *App) decodeSelected(ctx context.Context, src Source, cfg Configs, hosts []netip.Addr, sel device.Selector) []decoded {
	if sel.Empty() {
		return a.decodeAll(ctx, src, cfg, hosts)
	}
	wanted := make([]netip.Addr, 0, len(hosts))
	for _, h := range hosts {
		if sel.MayMatchKnown(a.sourceIdentity(h)) {
			wanted = append(wanted, h)
		}
	}
	results := a.decodeAll(ctx, src, cfg, wanted)
	return slices.DeleteFunc(results, func(r decoded) bool { return !r.dev.Matches(sel, a.sourceIdentity(r.host)) })
}

// decodeAll decodes the captures of hosts concurrently, overlaying their
// configurations when cfg is set.
func (a *App) decodeAll(ctx context.Context, src Source, cfg Configs, hosts []netip.Addr) []decoded {
	results := make([]decoded, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.GOMAXPROCS(0))
schedule:
	for n, h := range hosts {
		select {
		case <-ctx.Done():
			break schedule
		case sem <- struct{}{}:
		}
		// Cancellation and a newly released slot can become ready together.
		if ctx.Err() != nil {
			<-sem
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			results[n] = a.decodeOne(ctx, src, cfg, h)
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return results
}

func (a *App) decodeOne(ctx context.Context, src Source, cfg Configs, h netip.Addr) decoded {
	r := decoded{host: h}
	c, err := src.Load(ctx, h)
	if err != nil {
		r.err = err
		return r
	}
	if c.Host != h {
		r.err = ErrNoCaptures
		return r
	}
	r = a.decodeCapture(ctx, c, cfg, nil)
	if r.err == nil && !observed(r.dev, nil) {
		r.err = ErrNoCaptures
	}
	if r.err == nil {
		r.partial = r.partial || len(c.Failures()) > 0
	}
	return r
}

func (a *App) decodeCapture(ctx context.Context, c capture.Capture, cfg Configs, parent *swtele.Device) decoded {
	h := c.Host
	r := decoded{host: h}
	if c.Empty() {
		r.err = ErrNoCaptures
		return r
	}
	id := device.Device{ID: h.String(), Mgmt: h}
	if parent != nil {
		id = parent.Identity
	}
	if a.Inventory != nil {
		if d, ok := a.Inventory.ByAddr(h); ok {
			id = d
		}
	}
	if r.dev, r.err = a.Decoder.Decode(ctx, id, c); r.err != nil {
		return r
	}
	if r.input, r.err = captureDigest(c); r.err != nil {
		return r
	}
	if r.dev.Coverage.Complete(swtele.DimMAC) {
		r.macAt = r.dev.Collected[swtele.DimMAC]
	}
	if cfg != nil {
		if err := a.overlayConfig(ctx, r.dev, cfg); err != nil {
			status, code := evidence.StatusFailed, "config_unreadable"
			if errors.Is(err, ErrUnsupported) {
				status, code = evidence.StatusUnsupported, "config_unsupported"
			}
			r.dev.Observe(swtele.DimConfig, status, evidence.Issue{Code: code})
			r.partial = true
		}
	}
	if !r.partial && parent != nil && cache.DeviceKey(r.dev.Identity, r.dev.Identity.Labels["view"]) == cache.DeviceKey(parent.Identity, parent.Identity.Labels["view"]) {
		if r.dev.Config == nil && parent.Config != nil {
			inheritConfig(r.dev, parent)
		}
		if parent.Backup != nil {
			r.dev.Backup = parent.Backup
			r.dev.Observe(swtele.DimConfigBackup, parent.Coverage.Status(swtele.DimConfigBackup))
			r.dev.Collect(swtele.DimConfigBackup, parent.Backup.At)
			if rc, ok := parent.Acquisition[swtele.DimConfigBackup]; ok {
				r.dev.ObserveAcquisition(rc)
			}
		}
	}
	return r
}

func (a *App) overlayConfig(ctx context.Context, d *swtele.Device, cfg Configs) error {
	host := d.Identity.Mgmt
	text, at, ok, err := cfg.Config(ctx, host)
	if err != nil || !ok {
		return err
	}
	if err := a.Decoder.Overlay(ctx, d, text, at); err != nil || d.Config == nil {
		return err
	}
	if source, ok := cfg.(interface{ TimeBasis(host netip.Addr) string }); ok {
		d.Config.TimeBasis = source.TimeBasis(host)
	}
	if d.Config.TimeBasis != "file_mtime" {
		d.Collect(swtele.DimConfig, at)
	}
	return nil
}

func inheritConfig(d, parent *swtele.Device) {
	d.Config = parent.Config
	d.Observe(swtele.DimConfig, parent.Coverage.Status(swtele.DimConfig))
	d.Collect(swtele.DimConfig, parent.Collected[swtele.DimConfig])
}
