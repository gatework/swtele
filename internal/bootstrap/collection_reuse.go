package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// ReuseAge caps a requested maximum age at the environment freshness.
// Only a complete batch requires both runtime and configuration evidence.
func (r *Resources) ReuseAge(requested time.Duration, configuration bool) time.Duration {
	if r.Environment == nil || r.Environment.Paths.Dir == "" {
		return requested
	}
	policy := nboot.ResolvedCollection{RuntimeTTL: r.Environment.RuntimeTTL, ConfigTTL: r.Environment.ConfigTTL}
	// A whole batch includes fast probes. A caller can shorten their window,
	// but even an explicit --max-age cannot extend it. Individual probes
	// are capped separately by the per-dimension TTL.
	if configuration {
		requested = min(requested, r.Environment.FastAge())
	}
	return policy.ReuseAge(requested, true, configuration)
}

// ReusableCollection verifies the complete selected native batch, including
// the exact runtime inputs, guarded backup and all current profile commands.
// A missing, stale or partial member leaves the full collection to the caller.
func (r *Resources) ReusableCollection(ctx context.Context, sel device.Selector, maxAge time.Duration, now time.Time) (string, error) {
	if r.runtime == nil || maxAge <= 0 || now.IsZero() {
		return "", nil
	}
	l, m, err := r.App.Ledgers.LoadSelected(ctx, "", ledger.Selection{Selectors: []device.Selector{sel}})
	if errors.Is(err, ledger.ErrNoBatch) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if m.Refreshed == nil || len(m.Refreshed.Dims) > 0 || len(m.Receipts) == 0 {
		return "", nil
	}
	targets, err := r.runtime.Targets(sel, l)
	if err != nil || len(targets) == 0 {
		return "", err
	}
	rcs := make(map[netip.Addr]*cache.Receipt, len(m.Receipts))
	for i := range m.Receipts {
		rc := &m.Receipts[i]
		if _, exists := rcs[rc.Device.Mgmt]; exists {
			return "", nil
		}
		rcs[rc.Device.Mgmt] = rc
	}
	dir := r.configurationArchive()
	stored, err := archive.OpenExisting(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", ctx.Err()
	}
	if err != nil {
		return "", failure.Wrap(failure.CodeStorage, "open configuration archive", err)
	}
	a := &nativeConfigArchive{dir: dir, store: stored}
	maxAge = r.ReuseAge(maxAge, true)
	proof := nativeBatchProof{archive: a, start: now.Add(-maxAge), end: now, root: filepath.Join(r.Data, "raw")}
	for _, d := range targets {
		h := d.Mgmt.String()
		p := nativeMemberProfile(d, r.runtime.extra)
		member := l.ByMgmt(d.Mgmt)
		if p == nil || member == nil || !slices.Contains(m.Refreshed.Hosts, h) || slices.Contains(m.Failed, h) || slices.Contains(m.Partial, h) {
			return "", ctx.Err()
		}
		current, err := proof.current(ctx, d, member, rcs[d.Mgmt], m.Inputs[h], p)
		if err != nil || !current {
			return "", err
		}
	}
	latest, err := r.App.Ledgers.Latest(ctx)
	if err != nil || latest != m.Batch {
		return "", err
	}
	return m.Batch, nil
}

type nativeBatchProof struct {
	archive    *nativeConfigArchive
	start, end time.Time
	root       string
}

func (p *nativeBatchProof) fresh(at time.Time) bool {
	return !at.IsZero() && !at.Before(p.start) && !at.After(p.end)
}

func (p *nativeBatchProof) current(ctx context.Context, d device.Device, member *swtele.Device, rc *cache.Receipt, input evidence.Digest, plan *platformPlan) (bool, error) {
	b := member.Backup
	key := cache.DeviceKey(d, d.Labels["view"])
	if rc == nil || rc.DeviceKey() != key || rc.Failure != "" || ledger.IdentityConflict(*rc) || (rc.Source != cache.SourceCollected && rc.Source != cache.SourceReused) || b == nil || b.DeviceKey != key || !p.fresh(b.At) || !b.Digest.Valid() || !b.Procedure.Valid() || !member.Coverage.Complete(swtele.DimConfigBackup) {
		return false, ctx.Err()
	}
	if dkey := cache.DeviceKey(member.Identity, member.Identity.Labels["view"]); dkey != key {
		return false, ctx.Err()
	}
	if status := member.Coverage.Status(swtele.DimConfig); status != evidence.StatusUnsupported && (status != evidence.StatusComplete || member.Config == nil || !member.Config.At.Equal(b.At)) {
		return false, ctx.Err()
	}
	var cfg *cache.DimensionReceipt
	byDimension := map[evidence.Dimension][]cache.CommandReceipt{}
	for i := range rc.Dimensions {
		dim := &rc.Dimensions[i]
		if len(dim.Commands) == 0 {
			continue
		}
		if !ledger.DimensionStatus(*dim).Complete() || !member.Coverage.Complete(dim.Dimension) || !p.fresh(dim.ObservedAt) {
			return false, ctx.Err()
		}
		if dim.Dimension == swtele.DimConfigBackup {
			cfg = dim
			continue
		}
		byDimension[dim.Dimension] = dim.Commands
	}
	if cfg == nil || !cfg.ObservedAt.Equal(cache.SummarizeCommands(cfg.Dimension, cfg.Commands).ObservedAt) {
		return false, ctx.Err()
	}
	backed, err := p.backed(ctx, d, b, cfg, plan)
	if err != nil || !backed {
		return false, err
	}
	text, err := p.archive.text(ctx, *b)
	if err != nil {
		return false, readProofError(ctx, err)
	}
	raw, err := snapshot.ReadDir(ctx, filepath.Join(p.root, d.Mgmt.String()))
	if err != nil {
		return false, readProofError(ctx, err)
	}
	if raw.DeviceKey != key || !ledger.MatchesInput(raw, input) {
		return false, ctx.Err()
	}
	extra, err := vendors.DependentCommands(ctx, d, text, raw, plan.runtime)
	if err != nil {
		return false, ctx.Err()
	}
	required := slices.Concat(plan.runtime, extra)
	return p.runtime(d, raw, byDimension, required), ctx.Err()
}

func (p *nativeBatchProof) runtime(d device.Device, raw capture.Capture, dimensions map[evidence.Dimension][]cache.CommandReceipt, required []string) bool {
	outputs := make(map[string]capture.Output, len(raw.Outputs))
	for _, o := range raw.Outputs {
		outputs[o.Command] = o
	}
	attested := make(map[evidence.Dimension]map[string]bool, len(dimensions))
	for dim, receipts := range dimensions {
		attested[dim] = make(map[string]bool, len(receipts))
		for _, rc := range receipts {
			o, ok := outputs[rc.Command]
			if !ok || !p.matches(o, rc) {
				return false
			}
			attested[dim][rc.Command] = true
		}
	}
	for _, cmd := range required {
		o, ok := outputs[cmd]
		if !ok || !p.fresh(o.RecordedAt) || !o.OK() || vendors.RejectedOutput(o) {
			return false
		}
		for _, dim := range vendors.CommandDimensions(d.Platform, cmd) {
			if !attested[dim][cmd] {
				return false
			}
		}
	}
	return true
}

func (p *nativeBatchProof) matches(o capture.Output, rc cache.CommandReceipt) bool {
	return o.OK() && p.fresh(o.RecordedAt) && rc.Command == o.Command && rc.Failure == "" && (rc.Source == cache.SourceCollected || rc.Source == cache.SourceReused) && rc.ObservedAt.Equal(o.RecordedAt) && rc.Digest == o.Digest() && matchesCollection(o, rc)
}

func (p *nativeBatchProof) backed(ctx context.Context, d device.Device, b *swtele.ConfigurationBackup, rc *cache.DimensionReceipt, plan *platformPlan) (bool, error) {
	if len(rc.Commands) != len(plan.config) {
		return false, ctx.Err()
	}
	raw, err := snapshot.ReadDir(ctx, filepath.Join(p.archive.dir, "procedures", string(b.Procedure), d.Mgmt.String()))
	if err != nil {
		return false, readProofError(ctx, err)
	}
	if raw.DeviceKey != b.DeviceKey || len(raw.Outputs) != len(rc.Commands) || !raw.RecordedAt().Equal(b.At) || procedureDigest(raw) != b.Procedure {
		return false, ctx.Err()
	}
	for i, o := range raw.Outputs {
		if o.Command != plan.config[i] || !p.matches(o, rc.Commands[i]) {
			return false, ctx.Err()
		}
	}
	return true, ctx.Err()
}

// Missing or expired inputs allow a fresh collection. An unreadable or
// corrupt store must not silently turn a cache request into network I/O.
func readProofError(ctx context.Context, err error) error {
	if ctx.Err() != nil || errors.Is(err, archive.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return ctx.Err()
	}
	return failure.Wrap(failure.CodeStorage, "verify collection evidence", err)
}
