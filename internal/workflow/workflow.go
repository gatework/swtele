// Package workflow holds the use cases of swtele: import captures into a
// ledger batch, load batches, locate endpoints, assess risks. It reaches
// the outside world only through the ports defined here.
package workflow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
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
	Previous(batch string) (string, error)
	Batches() ([]string, error)
	Latest(ctx context.Context) (string, error)
	Manifest(ctx context.Context, batch string) (ledger.Manifest, error)
	Prune(ctx context.Context, keep int) (int, error)
	// Metrics returns the current schema, rebuilding a missing or old cache
	// from the owning batch.
	Metrics(ctx context.Context, batch string) (metrics.Snapshot, error)
}

// Inventory names the devices of a source: identity, platform, site.
// Hosts it does not know keep their address as identity.
type Inventory interface {
	ByAddr(host netip.Addr) (device.Device, bool)
}

// History keeps endpoint attachments across batches.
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
	Targets  func(int)
	Started  func(netip.Addr)
	Finished func(netip.Addr, bool)
}

// CollectResult summarizes a collection.
type CollectResult struct {
	Captures  []capture.Capture `json:"-"`
	Devices   int               `json:"devices"`
	Collected int               `json:"collected"`
	Failed    []string          `json:"failed,omitempty"`
	Partial   []string          `json:"partial,omitempty"`
	Receipts  []cache.Receipt   `json:"receipts,omitempty"`
}

// StoredReceipt records the covered dimensions of an existing observation.
func StoredReceipt(d *swtele.Device, source cache.Source, dims []evidence.Dimension) cache.Receipt {
	r := cache.Receipt{Device: d.Identity, Source: source, Stored: true}
	if len(dims) == 0 {
		dims = d.Coverage.Dimensions()
	}
	for _, dim := range dims {
		r.Dimensions = append(r.Dimensions, cache.DimensionReceipt{Dimension: dim, Status: d.Coverage.Status(dim), Source: source, ObservedAt: d.Collected[dim]})
	}
	return r
}

// parsedReceipt reconciles device command outcomes with the decoder's assessment
// of their contents. A CLI can reject a command even if its transport succeeded.
func parsedReceipt(r *cache.Receipt, d *swtele.Device) bool {
	complete := r.Failure == ""
	for i, dim := range r.Dimensions {
		if dim.Status == evidence.StatusUnsupported {
			continue
		}
		status := evidence.Worse(dim.Status, d.Coverage.Status(dim.Dimension))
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
	Ledgers Ledgers
	History History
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
	Manifest ledger.Manifest
	Decoded  int
	// Configured counts devices whose configuration was overlaid.
	Configured int
	Failed     []string
	// Unsupported lists hosts of platforms without a decoder yet.
	Unsupported []string `json:"unsupported,omitempty"`
	// Endpoints is how many endpoints were placed on an access port, and
	// Moves those that changed port since the previous batch.
	Endpoints int           `json:"endpoints"`
	Moves     []locate.Move `json:"moves,omitempty"`
}

// Import decodes a source into a new batch. A scoped import records the exact
// source addresses it admitted so later rebuilds retain the same fleet.
func (a *App) Import(ctx context.Context, src Source, cfg Configs, sel device.Selector) (ImportResult, error) {
	return a.importSource(ctx, src, cfg, sel, nil)
}

// Changes compares two batches ("" for the latest and the one before it).
func (a *App) Changes(ctx context.Context, from, to string) ([]delta.Change, string, string, error) {
	cur, err := a.Open(ctx, to, from == "")
	if err != nil {
		return nil, "", "", err
	}
	prev := cur.Prev
	if from != "" {
		if prev, _, err = a.Ledgers.Load(ctx, from); err != nil {
			return nil, "", "", fmt.Errorf("workflow: %w", err)
		}
	}
	if prev == nil {
		return nil, "", cur.Ledger.Batch, ErrNoPrevious
	}
	return delta.Compare(prev, cur.Ledger), prev.Batch, cur.Ledger.Batch, nil
}

// Snapshots returns the metrics snapshots of the last n batches up to
// and including batch ("" for the latest), oldest first. A batch without
// a snapshot is loaded once and its snapshot written back.
func (a *App) Snapshots(ctx context.Context, batch string, n int) ([]metrics.Snapshot, error) {
	if n <= 0 {
		return nil, errors.New("workflow: batch count must be positive")
	}
	list, err := a.Ledgers.Batches()
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	if batch == "" {
		if batch, err = a.Ledgers.Latest(ctx); err != nil {
			return nil, fmt.Errorf("workflow: %w", err)
		}
	}
	end := slices.Index(list, batch)
	if end < 0 {
		return nil, fmt.Errorf("workflow: unknown batch %s", batch)
	}
	list = list[max(0, end+1-n) : end+1]
	out := make([]metrics.Snapshot, 0, len(list))
	for _, b := range list {
		m, err := a.Ledgers.Metrics(ctx, b)
		if err != nil {
			return nil, fmt.Errorf("workflow: %w", err)
		}
		out = append(out, m)
	}
	return out, nil
}

// ErrNoPrevious reports a comparison without an earlier batch.
var ErrNoPrevious = errors.New("workflow: no previous batch")

// View is a loaded batch with its derived topology, and the previous
// batch when there is one.
type View struct {
	Ledger   *ledger.Ledger
	Manifest ledger.Manifest
	Graph    *topology.Graph
	Prev     *ledger.Ledger
	withPrev bool
	// latestAtOpen distinguishes a deliberately selected historical batch
	// from a view overtaken by another publisher during collection.
	latestAtOpen string
}

// ErrUnsupported is what a Decoder returns for a platform it cannot
// decode; Import lists such hosts apart from failures.
var ErrUnsupported = errors.New("workflow: unsupported platform")

// ErrNoCaptures reports a source without any decodable capture.
var ErrNoCaptures = errors.New("workflow: no decodable capture")

// ErrNoDevice reports a device query that matches nothing.
var ErrNoDevice = errors.New("workflow: no such device")

// Open loads batch ("" for the latest) with its topology. withPrev also
// loads the batch before it, for growth checks.
func (a *App) Open(ctx context.Context, batch string, withPrev bool) (*View, error) {
	latest := batch
	if batch != "" {
		var err error
		if latest, err = a.latest(ctx); err != nil {
			return nil, err
		}
	}
	l, m, err := a.Ledgers.Load(ctx, batch)
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	if batch == "" {
		latest = m.Batch
	}
	v := &View{Ledger: l, Manifest: m, Graph: topology.Build(l), withPrev: withPrev, latestAtOpen: latest}
	if withPrev {
		prev := m.Parent
		if prev == "" {
			if prev, err = a.Ledgers.Previous(m.Batch); err != nil {
				return nil, fmt.Errorf("workflow: %w", err)
			}
		}
		if prev != "" {
			v.Prev, _, err = a.Ledgers.Load(ctx, prev)
			if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
				return nil, fmt.Errorf("workflow: %w", err)
			}
		}
	}
	return v, nil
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

// recordedSource can identify a capture using a matching historical receipt.
type recordedSource interface {
	RecordedDevice(ctx context.Context, c capture.Capture) (device.Device, bool, error)
}

// ReadSnapshot decodes an external snapshot in memory, preserving the source observation times.
func (a *App) ReadSnapshot(ctx context.Context, src Source, sel device.Selector) (*View, error) {
	hosts, err := src.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	m := ledger.Manifest{Source: src.Name(), Batch: "snapshot"}
	var devs []*swtele.Device
	for _, r := range a.decodeSelected(ctx, src, nil, hosts, sel) {
		if r.err != nil {
			m.Failed = append(m.Failed, r.host.String())
			continue
		}
		devs = append(devs, r.dev)
		if r.dev.Observed.After(m.At) {
			m.At = r.dev.Observed
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, ErrNoCaptures
	}
	l := ledger.New(m.Batch, m.At, devs)
	return &View{Manifest: m, Ledger: l, Graph: topology.Build(l)}, nil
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
		id.Version = cmp.Or(d.System.Version, id.Version)
		id.Model = cmp.Or(d.System.Model, id.Model)
		out[d] = p.Evaluate(id, v.Ledger.At)
	}
	return out
}

// Trace returns the layer-2 path between two endpoints.
func (v *View) Trace(src, dst string, o locate.Options) path.Result {
	return path.New(v.Ledger, v.Graph, locate.New(v.Ledger, v.Graph, o)).Trace(src, dst)
}

// DeviceAssessment is the assessment of one device.
type DeviceAssessment struct {
	Device     *swtele.Device
	Assessment assess.Assessment
}

// AssessPrevious runs the risk catalog over the devices of the previous
// batch that match devs by address, for comparing findings.
func (v *View) AssessPrevious(ctx context.Context, policy assess.Policy, devs []*swtele.Device) ([]DeviceAssessment, error) {
	if v.Prev == nil {
		return nil, nil
	}
	want := map[netip.Addr]bool{}
	for _, d := range devs {
		want[d.Identity.Mgmt] = true
	}
	pv := &View{Ledger: v.Prev, Graph: topology.Build(v.Prev)}
	return pv.Assess(ctx, policy, func(d *swtele.Device) bool { return want[d.Identity.Mgmt] })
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
	var out []DeviceAssessment
	for _, d := range v.Ledger.Devices() {
		if keep != nil && !keep(d) {
			continue
		}
		t := &check.Target{Ledger: v.Ledger, Graph: v.Graph, Device: d}
		if v.Prev != nil {
			t.Prev = v.Prev.Device(d.Identity.Mgmt.String())
		}
		a, err := eng.Run(ctx, t, d.Coverage)
		if err != nil {
			return nil, fmt.Errorf("workflow: assess %s: %w", d.Name(), err)
		}
		out = append(out, DeviceAssessment{Device: d, Assessment: a})
	}
	slices.SortFunc(out, func(a, b DeviceAssessment) int {
		return cmp.Or(cmp.Compare(b.Assessment.Highest(), a.Assessment.Highest()), cmp.Compare(len(b.Assessment.Findings), len(a.Assessment.Findings)))
	})
	return out, nil
}

func (a *App) importSource(ctx context.Context, src Source, cfg Configs, sel device.Selector, recorded []string) (ImportResult, error) {
	expected, err := a.latest(ctx)
	if err != nil {
		return ImportResult{}, err
	}
	var hosts []netip.Addr
	if recorded == nil {
		hosts, err = src.Hosts(ctx)
		if err != nil {
			return ImportResult{}, fmt.Errorf("workflow: %w", err)
		}
	} else {
		for _, raw := range recorded {
			h, err := netip.ParseAddr(raw)
			if err != nil {
				return ImportResult{}, fmt.Errorf("workflow: %w", err)
			}
			hosts = append(hosts, h)
		}
	}
	results := a.decodeSelected(ctx, src, cfg, hosts, sel)
	m := ledger.Manifest{Source: src.Name()}
	if !sel.Empty() || recorded != nil {
		for _, r := range results {
			m.SourceHosts = append(m.SourceHosts, r.host.String())
		}
	}
	out, err := a.publish(ctx, expected, m, results, nil, nil)
	return out.ImportResult, err
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

type decoded struct {
	dev   *swtele.Device
	host  netip.Addr
	err   error
	input evidence.Digest
	macAt time.Time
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
	_, recorded := src.(recordedSource)
	for _, h := range hosts {
		id := a.sourceIdentity(h)
		if recorded {
			id = device.Device{Mgmt: h}
		}
		if sel.MayMatchKnown(id) {
			wanted = append(wanted, h)
		}
	}
	results := a.decodeAll(ctx, src, cfg, wanted)
	return slices.DeleteFunc(results, func(r decoded) bool {
		if r.dev != nil {
			return !r.dev.Matches(sel, r.dev.Identity)
		}
		return !sel.MayMatchKnown(device.Device{Mgmt: r.host})
	})
}

// decodeAll decodes the captures of hosts concurrently, overlaying their
// configurations when cfg is set.
func (a *App) decodeAll(ctx context.Context, src Source, cfg Configs, hosts []netip.Addr) []decoded {
	results := make([]decoded, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.GOMAXPROCS(0))
	for n, h := range hosts {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			results[n] = a.decodeOne(ctx, src, cfg, h)
		})
	}
	wg.Wait()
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
	if s, ok := src.(recordedSource); ok {
		id, found, err := s.RecordedDevice(ctx, c)
		if err != nil {
			r.err = err
			return r
		}
		if found {
			return a.decodeDevice(ctx, c, cfg, nil, id)
		}
		if c.DeviceKey != "" && a.Inventory != nil {
			if member, ok := a.Inventory.ByAddr(h); ok && cache.DeviceKey(member, member.Labels["view"]) != c.DeviceKey {
				r.err = fmt.Errorf("snapshot: inventory identity differs from capture for %s", h)
				return r
			}
		}
	}
	return a.decodeCapture(ctx, c, cfg, nil)
}

func (a *App) decodeCapture(ctx context.Context, c capture.Capture, cfg Configs, parent *swtele.Device) decoded {
	h := c.Host
	id := device.Device{ID: h.String(), Mgmt: h}
	if parent != nil {
		id = parent.Identity
	}
	if a.Inventory != nil {
		if d, ok := a.Inventory.ByAddr(h); ok {
			id = d
		}
	}
	return a.decodeDevice(ctx, c, cfg, parent, id)
}

func (a *App) decodeDevice(ctx context.Context, c capture.Capture, cfg Configs, parent *swtele.Device, id device.Device) decoded {
	h := c.Host
	r := decoded{host: h}
	if c.Empty() {
		r.err = ErrNoCaptures
		return r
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
		text, at, ok, err := cfg.Config(ctx, h)
		if err == nil && ok {
			err = a.Decoder.Overlay(ctx, r.dev, text, at)
			if err == nil && r.dev.Config != nil {
				r.dev.Collect(swtele.DimConfig, at)
			}
		}
		if err != nil && !errors.Is(err, ErrUnsupported) {
			r.dev.Issues = append(r.dev.Issues, evidence.Issue{Code: "config_unreadable"})
		}
	}
	if r.dev.Config == nil && parent != nil && parent.Config != nil {
		inheritConfig(r.dev, parent)
	}
	return r
}

func inheritConfig(d, parent *swtele.Device) {
	d.Config = parent.Config
	d.System.Version = cmp.Or(d.System.Version, parent.Config.Version)
	d.Observe(swtele.DimConfig, parent.Coverage.Status(swtele.DimConfig))
	d.Collect(swtele.DimConfig, parent.Collected[swtele.DimConfig])
}
