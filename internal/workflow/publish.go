package workflow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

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
func (a *App) Collect(ctx context.Context, selection device.Selector, cfg Configs, events CollectionEvents) (CollectResult, ImportResult, error) {
	if a.Collector == nil {
		return CollectResult{}, ImportResult{}, ErrNoCollector
	}
	expected, err := a.latest(ctx)
	if err != nil {
		return CollectResult{}, ImportResult{}, err
	}
	var previous *ledger.Ledger
	var parent ledger.Manifest
	m := ledger.Manifest{Source: a.Collector.Source().Name(), Parent: expected, Refreshed: &ledger.Refreshed{}}
	if expected != "" {
		if previous, parent, err = a.Ledgers.Load(ctx, expected); err != nil {
			return CollectResult{}, ImportResult{}, fmt.Errorf("workflow: %w", err)
		}
		m.Source = parent.Source
	}
	cr, err := a.Collector.Collect(ctx, selection, previous, events)
	if err != nil {
		return cr, ImportResult{}, fmt.Errorf("workflow: %w", err)
	}
	m.Failed = slices.Clone(cr.Failed)
	m.Receipts = cr.Receipts
	results := make([]decoded, 0, len(cr.Captures))
	inputs := make([]capture.Capture, 0, len(cr.Captures))
	captures := cr.Captures
	cr.Captures = nil
	rcByHost := receiptIndex(cr.Receipts)
	for _, fresh := range captures {
		c := onlineInput(capture.Capture{}, fresh)
		var old *swtele.Device
		if previous != nil {
			old = previous.ByMgmt(c.Host)
		}
		r := a.decodeCapture(ctx, c, cfg, old)
		if r.err == nil && !observed(r.dev, nil) {
			r.err = ErrNoCaptures
		}
		results = append(results, r)
		if rc := rcByHost[c.Host]; r.err != nil && rc != nil && rc.Failure == "" {
			rc.Failure = failure.CodeIncomplete
		}
		if r.err == nil {
			if rc := rcByHost[c.Host]; rc != nil && !parsedReceipt(rc, r.dev) {
				cr.Partial = append(cr.Partial, c.Host.String())
			}
			inputs = append(inputs, c)
		}
	}
	slices.Sort(cr.Partial)
	cr.Partial = slices.Compact(cr.Partial)
	ir, err := a.publish(ctx, expected, m, results, inputs, previous)
	cr.View, cr.Collected = ir.view, ir.Decoded
	if cr.View != nil && previous != nil {
		cr.View.Prev, cr.View.withPrev = previous, true
		cr.View.previous = &View{Ledger: previous, Manifest: parent}
	}
	for i, rc := range cr.Receipts {
		if rc.Source == cache.SourceCollected && ir.Manifest.Refreshed != nil {
			_, cr.Receipts[i].Stored = slices.BinarySearch(ir.Manifest.Refreshed.Hosts, rc.Device.Mgmt.String())
		}
	}
	cr.Failed = slices.Concat(ir.Failed, ir.Unsupported)
	slices.Sort(cr.Failed)
	return cr, ir.ImportResult, err
}

// Rebuild replays an offline source. Online batches span the original
// source and the raw cache, so replay their recorded fleet and inputs.
func (a *App) Rebuild(ctx context.Context, v *View, raw Source, cfg Configs, sel device.Selector) (ImportResult, error) {
	m := v.Manifest
	if m.Refreshed == nil && m.Parent == "" && m.ReplayedFrom == "" {
		if a.OpenSource == nil {
			return ImportResult{}, ErrNoSource
		}
		src, err := a.OpenSource(m.Source)
		if err != nil {
			return ImportResult{}, fmt.Errorf("workflow: %w", err)
		}
		return a.importSource(ctx, src, cfg, sel, m.SourceHosts)
	}
	expected, err := a.latest(ctx)
	if err != nil {
		return ImportResult{}, err
	}
	sources := a.parentSources(m.Source, raw)
	var results []decoded
	var receipts []cache.Receipt
	previous := receiptIndex(m.Receipts)
	for _, d := range v.Ledger.Select(sel) {
		h := d.Identity.Mgmt.String()
		input, ok := a.parentInput(ctx, d, m.Inputs[h], sources)
		if err := ctx.Err(); err != nil {
			return ImportResult{}, fmt.Errorf("workflow: %w", err)
		}
		if !ok {
			return ImportResult{}, fmt.Errorf("%w: %s", ErrNoSource, h)
		}
		r := a.decodeCapture(ctx, input, cfg, d)
		if r.err != nil {
			return ImportResult{}, fmt.Errorf("workflow: rebuild %s: %w", h, r.err)
		}
		for _, observation := range d.Acquisition {
			r.dev.ObserveAcquisition(observationFrom(observation, cache.SourceStored))
		}
		if d.UnverifiedPlan {
			r.dev.MarkUnverifiedPlan()
		}
		// A replay can reproduce a saved observation, never a new attempt.
		if rc := previous[d.Identity.Mgmt]; rc != nil && !rc.Stored {
			receipts = append(receipts, storedFailure(rc))
		} else if len(d.Acquisition) > 0 || d.UnverifiedPlan {
			receipts = append(receipts, StoredReceipt(r.dev, cache.SourceStored, nil))
		}
		results = append(results, r)
	}
	failed := m.Failed
	if !sel.Empty() {
		failed = slices.DeleteFunc(slices.Clone(failed), func(raw string) bool {
			h, err := netip.ParseAddr(raw)
			return err != nil || !v.Ledger.ByMgmt(h).Matches(sel, a.sourceIdentity(h))
		})
	}
	for _, host := range failed {
		h, err := netip.ParseAddr(host)
		if err == nil && v.Ledger.Device(host) == nil && previous[h] != nil {
			receipts = append(receipts, storedFailure(previous[h]))
		}
	}
	out, err := a.publish(ctx, expected, ledger.Manifest{Source: m.Source, ReplayedFrom: m.Batch, Failed: failed, Receipts: receipts}, results, nil, nil)
	return out.ImportResult, err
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
func (a *App) publish(ctx context.Context, expected string, m ledger.Manifest, results []decoded, inputs []capture.Capture, parent *ledger.Ledger) (publishedBatch, error) {
	out := publishedBatch{ImportResult: ImportResult{Failed: m.Failed}}
	devs := make([]*swtele.Device, 0, len(results))
	macTimes := map[string]time.Time{}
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
			if !r.macAt.IsZero() && r.dev.Coverage.Complete(swtele.DimMAC) {
				if at := r.dev.Collected[swtele.DimMAC]; !at.IsZero() {
					macTimes[host] = at
				}
			}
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
	m.At, m.Failed = a.now().UTC(), out.Failed
	if m.Refreshed != nil {
		m.Failed = slices.Concat(m.Failed, out.Unsupported)
	}
	published, err := a.Ledgers.Publish(ctx, expected, m, devs, inputs)
	if err != nil && published.Batch == "" {
		return out, fmt.Errorf("workflow: %w", err)
	}
	out.Manifest = published
	if published.Refreshed != nil || a.History != nil {
		out.view = publishedView(published, parent, devs)
	}
	if err == nil && a.History != nil {
		err = a.record(ctx, &out, macTimes)
	}
	if err == nil {
		_, err = a.Ledgers.Prune(ctx, a.Retain)
	}
	if err != nil {
		return out, &BatchCommittedError{Batch: published.Batch, Err: err}
	}
	return out, nil
}

// publishedView uses the exact parent already loaded by the caller. History
// and the refreshing command can finish even if a later writer prunes this batch.
func publishedView(m ledger.Manifest, parent *ledger.Ledger, devs []*swtele.Device) *View {
	if parent != nil {
		for _, d := range parent.Devices() {
			if _, replaced := slices.BinarySearch(m.Refreshed.Hosts, d.Identity.Mgmt.String()); replaced {
				continue
			}
			// The new topology may change a model inferred from a neighbor.
			inherited := *d
			if inherited.System.ModelFrom == "neighbor" {
				inherited.System.Model, inherited.System.ModelFrom = "", ""
			}
			devs = append(devs, &inherited)
		}
	}
	l := ledger.New(m.Batch, m.At, devs)
	return &View{Manifest: m, Ledger: l, Graph: topology.Build(l), latestAtOpen: m.Batch}
}

func (a *App) record(ctx context.Context, out *publishedBatch, macTimes map[string]time.Time) error {
	m := out.Manifest
	var seen []locate.Sighting
	if len(macTimes) > 0 {
		for _, x := range out.view.Sightings(locate.Options{}) {
			if at, ok := macTimes[x.Mgmt]; ok {
				x.ObservedAt = at
				seen = append(seen, x)
			}
		}
	}
	out.Endpoints = len(seen)
	var err error
	out.Moves, err = a.History.Record(ctx, m.Batch, m.At, seen, a.Keep)
	if err != nil {
		return fmt.Errorf("workflow: %w", err)
	}
	return nil
}

// observed tests only the dimensions supplied by this round's replies.
func observed(d *swtele.Device, dims []evidence.Dimension) bool {
	if len(dims) == 0 {
		dims = d.Coverage.Dimensions()
	}
	return slices.ContainsFunc(dims, func(dim evidence.Dimension) bool {
		return dim != swtele.DimConfig && d.Coverage.Status(dim).Usable()
	})
}
