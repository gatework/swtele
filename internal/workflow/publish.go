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
	m := ledger.Manifest{Source: a.Collector.Source().Name(), Parent: expected, Refreshed: &ledger.Refreshed{}}
	if expected != "" {
		var parent ledger.Manifest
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
			old = previous.Device(c.Host.String())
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
	cr.Collected = ir.Decoded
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
func (a *App) Rebuild(ctx context.Context, v *View, cache Source, cfg Configs, sel device.Selector) (ImportResult, error) {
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
	sources := a.parentSources(m.Source, cache)
	var results []decoded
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
		results = append(results, r)
	}
	failed := m.Failed
	if !sel.Empty() {
		failed = slices.DeleteFunc(slices.Clone(failed), func(raw string) bool {
			h, err := netip.ParseAddr(raw)
			return err != nil || !v.Ledger.AddressOwner(h).Matches(sel, a.sourceIdentity(h))
		})
	}
	out, err := a.publish(ctx, expected, ledger.Manifest{Source: m.Source, ReplayedFrom: m.Batch, Failed: failed}, results, nil, nil)
	return out.ImportResult, err
}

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
			if !r.macAt.IsZero() {
				macTimes[host] = r.macAt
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
	if err != nil {
		return out, fmt.Errorf("workflow: %w", err)
	}
	out.Manifest = published
	if parent != nil || a.History != nil {
		out.view = publishedView(published, parent, devs)
	}
	if a.History != nil {
		if err := a.record(ctx, &out, macTimes); err != nil {
			return out, err
		}
	}
	if _, err := a.Ledgers.Prune(ctx, a.Retain); err != nil {
		return out, fmt.Errorf("workflow: %w", err)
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
