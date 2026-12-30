package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

// CollectionRound owns the source observations staged for one device selection.
type CollectionRound struct {
	res       *Resources
	snapshots []overlay.Snapshot
	sources   []ledger.CollectionSource
	inputs    map[string][]producerInput
	notify    func(string)
	produce   func(context.Context, ObservationSource, string, []string) (producerResult, error)
}

// NewCollectionRound binds the inventory outcome and external inputs to a single publication.
func (r *Resources) NewCollectionRound(syncErr error, progress func(string)) *CollectionRound {
	round := &CollectionRound{res: r, inputs: map[string][]producerInput{}, notify: progress, produce: r.runProducer}
	if r.syncsInventory() {
		source := ledger.CollectionSource{Name: "netdisco", Kind: "inventory", Status: "complete"}
		if syncErr != nil {
			source.Status, source.Reason = "failed", "inventory_sync_failed"
		}
		round.sources = append(round.sources, source)
	}
	return round
}

// Sources returns the current source outcomes, including runs without a published ledger.
func (round *CollectionRound) Sources() []ledger.CollectionSource {
	return slices.Clone(round.sources)
}

// Workflow installs per-invocation source preparation without mutating shared watch state.
func (round *CollectionRound) Workflow(events *workflow.CollectionEvents) *workflow.App {
	r := round.res
	app := *r.App
	events.Prepare = func(ctx context.Context, targets []device.Device) error {
		return round.prepare(ctx, targets, false)
	}
	events.RoundInputs = round.deviceInputs
	app.FreezeExternal = func(_ context.Context, m *ledger.Manifest, _ map[netip.Addr]device.Device) error {
		m.CollectionSources = round.sources
		r.Config.SetLocationPolicy(m)
		return stageObservations(m, round.snapshots)
	}
	return &app
}

func (round *CollectionRound) prepare(ctx context.Context, targets []device.Device, dry bool) error {
	allow := operator.DeviceAuthorization(ctx)
	selected := make(map[netip.Addr]device.Device, len(targets))
	for _, d := range targets {
		if err := authorizeDevice(ctx, d); err != nil {
			return err
		}
		selected[d.Mgmt.Unmap()] = d
	}
	// A subprocess cannot inherit a per-device authorization callback.
	// A managed collection with an explicit scope therefore stays native.
	if allow != nil {
		return ctx.Err()
	}
	sources := round.res.producerSources()
	for _, src := range sources {
		rec := ledger.CollectionSource{Name: src.Name, Kind: string(src.Kind), Status: "planned"}
		if src.Path != "" || src.CollectionID != "" {
			round.readStatic(ctx, src, selected, dry, &rec)
		} else {
			round.run(ctx, src, selected, dry, &rec)
		}
		round.sources = append(round.sources, rec)
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	round.sources = appendUnconfigured(round.sources, sources)
	return nil
}

func appendUnconfigured(records []ledger.CollectionSource, sources []ObservationSource) []ledger.CollectionSource {
	for _, kind := range []overlay.Kind{overlay.Fabric, overlay.Wireless} {
		if !slices.ContainsFunc(sources, func(src ObservationSource) bool { return src.Kind == kind }) {
			records = append(records, ledger.CollectionSource{Name: string(kind), Kind: string(kind), Status: "not_applicable", Reason: "not_configured"})
		}
	}
	return records
}

// Keep a failed member's status independently of other members' verified evidence.
func finishSource(rec *ledger.CollectionSource, usable int, problems map[string]string) {
	rec.Status = "complete"
	for _, host := range rec.Hosts {
		if reason := problems[host]; reason != "" {
			if rec.HostFailures == nil {
				rec.HostFailures = make(map[string]string)
			}
			rec.HostFailures[host] = reason
			rec.Failed = append(rec.Failed, host)
			if rec.Reason == "" {
				rec.Reason = reason
			} else if rec.Reason != reason {
				rec.Reason = "multiple_source_failures"
			}
		}
	}
	if len(rec.Failed) > 0 {
		rec.Status = "partial"
		if usable == 0 {
			rec.Status = "failed"
		}
	}
}

func (round *CollectionRound) readStatic(ctx context.Context, src ObservationSource, selected map[netip.Addr]device.Device, dry bool, rec *ledger.CollectionSource) {
	if src.CollectionID != "" {
		rec.CollectionID = src.CollectionID
		now := time.Now().UTC()
		oldest := now.Add(-cmp.Or(round.res.Config.ObservationSkew, 30*time.Minute))
		if round.res.settings.Offline || round.res.settings.Pinned {
			oldest = time.Time{}
		}
		round.consumeCollection(ctx, rec, selected, oldest, now, false, dry)
		return
	}
	round.readStaticExport(ctx, src, selected, dry, rec)
}

func (round *CollectionRound) readStaticExport(ctx context.Context, src ObservationSource, selected map[netip.Addr]device.Device, dry bool, rec *ledger.CollectionSource) {
	dir, err := filepath.EvalSymlinks(src.Path)
	if err != nil {
		rec.Status, rec.Reason = "failed", "export_unavailable"
		return
	}
	dirs, err := snapshot.List(dir)
	if err != nil {
		rec.Status, rec.Reason = "failed", "export_unavailable"
		return
	}
	for _, member := range dirs {
		host, err := netip.ParseAddr(filepath.Base(member))
		if _, ok := selected[host.Unmap()]; err == nil && ok {
			rec.Hosts = append(rec.Hosts, host.String())
		}
	}
	if len(rec.Hosts) == 0 {
		rec.Status, rec.Reason = "not_applicable", "outside_selection"
		return
	}
	if dry {
		rec.Reason = "configured_export"
		return
	}
	if round.notify != nil {
		round.notify(src.Name)
	}
	now := time.Now().UTC()
	oldest := now.Add(-cmp.Or(round.res.Config.ObservationSkew, 30*time.Minute))
	snap := overlay.Snapshot{Kind: src.Kind, Origin: src.Name}
	problems := make(map[string]string)
	usable := 0
	for _, host := range rec.Hosts {
		c, err := snapshot.ReadExport(ctx, filepath.Join(dir, host), round.res.boot.EnvironmentName(round.res.Environment), selected[netip.MustParseAddr(host).Unmap()])
		if err != nil {
			problems[host] = "export_unreadable"
			continue
		}
		if ledger.CaptureConflict(c) {
			problems[host] = "identity_mismatch"
			continue
		}
		c.Outputs = slices.DeleteFunc(c.Outputs, func(o capture.Output) bool { return !observations.ProjectionCommand(src.Kind, o.Command) })
		n := len(c.Outputs)
		c.Outputs = slices.DeleteFunc(c.Outputs, func(o capture.Output) bool { return o.RecordedAt.Before(oldest) || o.RecordedAt.After(now) })
		projected, complete := observations.AppendDevice(ctx, &snap, c)
		if projected {
			usable++
		}
		if n != len(c.Outputs) {
			problems[host] = "stale_export"
		} else if !complete {
			problems[host] = "source_evidence_incomplete"
		}
	}
	if usable != 0 {
		round.snapshots = append(round.snapshots, snap)
	}
	finishSource(rec, usable, problems)
}

func (round *CollectionRound) run(ctx context.Context, src ObservationSource, selected map[netip.Addr]device.Device, dry bool, rec *ledger.CollectionSource) {
	candidates := make([]string, 0, len(selected))
	for _, h := range slices.SortedFunc(maps.Keys(selected), netip.Addr.Compare) {
		if producerPlatform(src.Kind, selected[h]) {
			candidates = append(candidates, h.String())
		}
	}
	if len(candidates) == 0 {
		rec.Status, rec.Reason = "not_applicable", "outside_selection"
		return
	}
	plan, err := round.produce(ctx, src, "", candidates)
	if err != nil {
		rec.Hosts = candidates
		rec.Status, rec.Reason = "failed", producerReason(err, "producer_plan_unavailable")
		return
	}
	chosen, err := producerMembers(src, plan, selected)
	if err != nil {
		rec.Hosts = candidates
		rec.Status, rec.Reason = "failed", "invalid_producer_plan"
		return
	}
	for _, h := range slices.SortedFunc(maps.Keys(chosen), netip.Addr.Compare) {
		rec.Hosts = append(rec.Hosts, h.String())
	}
	if len(rec.Hosts) == 0 {
		rec.Status, rec.Reason = "not_applicable", "outside_selection"
		return
	}
	if dry {
		return
	}
	if round.notify != nil {
		round.notify(src.Name)
	}
	root, err := producerRoot(round.res.Data, src.Kind)
	if err != nil {
		rec.Status, rec.Reason = "failed", "export_directory_unavailable"
		return
	}
	start := time.Now().UTC()
	response, runErr := round.produce(ctx, src, root, rec.Hosts)
	end := time.Now().UTC()
	if response.CollectionID != "" {
		// Once a producer identifies its immutable collection, a failed handoff
		// must not silently substitute the directory or the most recent run.
		if !validCollectionID(src.Kind, response.CollectionID) {
			rec.Failed = slices.Clone(rec.Hosts)
			rec.Status, rec.Reason = "failed", "invalid_producer_collection"
			return
		}
		rec.CollectionID = response.CollectionID
		round.consumeCollection(ctx, rec, chosen, start, end, true, false)
	} else {
		dir, ok := fixedExport(root, response.Path)
		if !ok {
			rec.Failed = slices.Clone(rec.Hosts)
			rec.Status, rec.Reason = "failed", producerReason(runErr, "producer_export_missing")
			return
		}
		rec.Batch = filepath.Join("sources", string(src.Kind), filepath.Base(root), filepath.Base(dir))
		round.consumeExport(ctx, rec, src.Kind, dir, response, chosen, selected, start, end)
	}
	if runErr != nil && rec.Status == "complete" {
		rec.Status, rec.Reason = "partial", "producer_partial"
	}
}

func (round *CollectionRound) consumeExport(ctx context.Context, rec *ledger.CollectionSource, kind overlay.Kind, dir string, result producerResult, chosen, selected map[netip.Addr]device.Device, start, end time.Time) {
	receipts := map[netip.Addr]*cache.Receipt{}
	outside := false
	for i := range result.Receipts {
		r := &result.Receipts[i]
		h := r.Device.Mgmt.Unmap()
		if _, ok := chosen[h]; !ok {
			outside = true
			continue
		}
		if _, exists := receipts[h]; exists {
			receipts[h] = nil // Ambiguous outcomes cannot attest this member.
		} else {
			receipts[h] = r
		}
	}
	// Inspect directory names only. Never open a member outside the selection.
	dirs, err := snapshot.List(dir)
	if err != nil {
		rec.Status, rec.Reason = "failed", "invalid_producer_export"
		return
	}
	for _, d := range dirs {
		if h, err := netip.ParseAddr(filepath.Base(d)); err == nil {
			_, found := chosen[h.Unmap()]
			outside = outside || !found
		}
	}
	snap := overlay.Snapshot{Kind: kind, Origin: rec.Name}
	problems := make(map[string]string)
	usable := 0
	for _, host := range rec.Hosts {
		h := netip.MustParseAddr(host)
		projected, reason := round.readProducerMember(ctx, &snap, filepath.Join(dir, host), receipts[h], chosen[h], selected[h], start, end)
		if projected {
			usable++
		}
		problems[host] = reason
	}
	if usable != 0 {
		round.snapshots = append(round.snapshots, snap)
	}
	finishSource(rec, usable, problems)
	if outside && rec.Reason == "" {
		rec.Status, rec.Reason = "partial", "producer_outside_selection"
	}
}

func (round *CollectionRound) readProducerMember(ctx context.Context, snap *overlay.Snapshot, dir string, r *cache.Receipt, member, native device.Device, start, end time.Time) (bool, string) {
	key := cache.DeviceKey(member, member.Labels["view"])
	if r == nil || r.DeviceKey() != key {
		return false, "invalid_producer_receipt"
	}
	if ledger.IdentityConflict(*r) {
		return false, "identity_mismatch"
	}
	// Exports have their own complete, validated sequence. Neither the
	// rolling snapshot nor an environment database is their commit point.
	if r.Source == cache.SourceUnavailable {
		if r.Failure != "" {
			return false, "producer_" + string(r.Failure)
		}
		return false, "producer_evidence_missing"
	}
	if r.Source != cache.SourceCollected && r.Source != cache.SourceReused {
		return false, "invalid_producer_receipt"
	}
	var extra func(string) bool
	if cache.DeviceKey(native, native.Labels["view"]) == key {
		p := nativeProfile(native.Platform, round.res.Config.ExtraCommands)
		extra = func(cmd string) bool { return nativeNeeds(p, cmd) }
	}
	c, err := snapshot.ReadExport(ctx, dir, round.res.boot.EnvironmentName(round.res.Environment), member)
	if err != nil {
		return false, "invalid_producer_export"
	}
	if ledger.CaptureConflict(c) {
		return false, "identity_mismatch"
	}
	wanted := func(cmd string) bool {
		return observations.ProjectionCommand(snap.Kind, cmd) || extra != nil && extra(cmd)
	}
	c.Outputs = slices.DeleteFunc(c.Outputs, func(o capture.Output) bool { return !wanted(o.Command) })
	proofs, partial, ok := verifyProducerCommands(c, r, wanted, start, end)
	if !ok {
		return false, "invalid_producer_receipt"
	}
	if extra != nil {
		nativeProofs := make(map[string]cache.CommandReceipt)
		for cmd, proof := range proofs {
			if extra(cmd) && proof.Failure == "" {
				nativeProofs[cmd] = proof
			}
		}
		if len(nativeProofs) != 0 {
			round.inputs[key] = append(round.inputs[key], producerInput{path: dir, commands: nativeProofs})
		}
	}
	projected, complete := observations.AppendDevice(ctx, snap, c)
	if r.Failure != "" {
		return projected, "producer_" + string(r.Failure)
	}
	if partial || !complete {
		return projected, "source_evidence_incomplete"
	}
	return projected, ""
}

// CollectionPlan is the read-only projection of the selectors and producer inventories.
type CollectionPlan struct {
	EmptyReason string                    `json:"empty_reason,omitempty"`
	Kind        string                    `json:"kind,omitempty"`
	Concurrency *nboot.ResolvedCollection `json:"concurrency,omitempty"`
	// InventorySize counts the frozen inventory before selection, including
	// unsupported members, exactly as the runtime scope check does.
	InventorySize int                       `json:"inventory_size"`
	Dimensions    []evidence.Dimension      `json:"dimensions,omitempty"`
	Devices       []PlannedDevice           `json:"devices"`
	Sources       []ledger.CollectionSource `json:"sources"`
}

// PlannedDevice includes the exact base commands and conditional probes for one device.
type PlannedDevice struct {
	workflow.NativePlan
	Pending     []evidence.Dimension `json:"pending,omitempty"`
	Reused      []evidence.Dimension `json:"reused,omitempty"`
	Unsupported []evidence.Dimension `json:"unsupported,omitempty"`
	Device      device.Device        `json:"device"`
	Status      string               `json:"status"`
}

// ErrNoTargets distinguishes an empty selection from an unavailable inventory.
var ErrNoTargets = errors.New("清单中没有匹配的设备")

// CollectionSelector intersects positional arguments and flags against the current inventory.
// A single selector can be evaluated directly by the collector against its publication parent.
func (r *Resources) CollectionSelector(
	ctx context.Context,
	positional device.Selector,
	flags device.Selector,
) (device.Selector, error) {
	if flags.Empty() {
		return positional, nil
	}
	if positional.Empty() {
		return flags, nil
	}
	targets, _, err := r.collectionTargets(ctx, positional, flags)
	if err != nil {
		return device.Selector{}, err
	}
	hosts := make([]string, len(targets))
	for i, d := range targets {
		hosts[i] = d.Mgmt.String()
	}
	return device.ParseSelector(hosts...)
}

// Filter current inventory members before opening their full device files. Filtering
// the old inventory first would discard exclusions on aliases and miss renamed devices.
func (r *Resources) collectionTargets(
	ctx context.Context,
	selectors ...device.Selector,
) ([]device.Device, string, error) {
	if r.runtime == nil {
		return nil, "", workflow.ErrNoCollector
	}
	var m ledger.Manifest
	batch, err := r.App.Ledgers.Latest(ctx)
	if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
		return nil, "", err
	}
	if err == nil {
		m, err = r.App.Ledgers.Manifest(ctx, batch)
		if err != nil {
			return nil, "", err
		}
	}
	targets := make([]device.Device, 0)
	for _, d := range r.runtime.inv.all {
		var old *swtele.Device
		if e, ok := m.Index[d.Mgmt.String()]; ok {
			old = e.SelectionDevice()
		}
		if !slices.ContainsFunc(selectors, func(sel device.Selector) bool { return !old.Matches(sel, d) }) {
			targets = append(targets, d.Clone())
		}
	}
	if len(targets) == 0 {
		return nil, "", ErrNoTargets
	}
	return targets, m.Batch, ctx.Err()
}

// CollectionKind returns the effective scope of the current invocation.
func (r *Resources) CollectionKind() string {
	return cmp.Or(r.settings.Kind, "both")
}

// PlanCollection resolves native reads and configured source memberships without opening a device.
func (r *Resources) PlanCollection(ctx context.Context, selectors ...device.Selector) (CollectionPlan, error) {
	plan := CollectionPlan{Kind: r.CollectionKind(), InventorySize: r.Inventory.Len(), Devices: []PlannedDevice{}, Sources: []ledger.CollectionSource{}}
	if r.syncsInventory() && (r.runtime == nil || len(r.runtime.inv.all) == 0) {
		plan.Sources = append(plan.Sources, ledger.CollectionSource{Name: "netdisco", Kind: "inventory", Status: "planned", Reason: "inventory_sync"})
		sources := r.producerSources()
		for _, src := range sources {
			plan.Sources = append(plan.Sources, ledger.CollectionSource{Name: src.Name, Kind: string(src.Kind), Status: "planned", Reason: "inventory_pending"})
		}
		plan.Sources = appendUnconfigured(plan.Sources, sources)
		return plan, ctx.Err()
	}
	// An initialized empty inventory is a valid preview even without a
	// named environment. A missing collector on a populated scope still fails.
	if r.runtime == nil && plan.InventorySize == 0 && (r.Inventory != nil || r.Environment != nil && r.Environment.Inventory != "") {
		return plan, ctx.Err()
	}
	targets, batch, err := r.collectionTargets(ctx, selectors...)
	if errors.Is(err, ErrNoTargets) {
		return plan, ctx.Err()
	}
	if err != nil {
		return plan, err
	}
	var previous *ledger.Ledger
	if batch != "" {
		hosts := make(map[string]bool, len(targets))
		for _, d := range targets {
			hosts[d.Mgmt.String()] = true
		}
		previous, _, err = r.App.Ledgers.LoadSelected(ctx, batch, ledger.Selection{Hosts: hosts})
		if err != nil {
			return plan, err
		}
	}
	for _, d := range targets {
		var old *swtele.Device
		if previous != nil {
			old = previous.ByMgmt(d.Mgmt)
		}
		row := PlannedDevice{Device: d, NativePlan: r.runtime.Plan(d, old), Status: "planned"}
		if len(row.Commands) == 0 {
			row.Status = "unsupported"
		}
		plan.Devices = append(plan.Devices, row)
	}
	round := r.NewCollectionRound(nil, nil)
	if len(round.sources) > 0 {
		round.sources[0].Status, round.sources[0].Reason = "planned", "inventory_sync"
	}
	err = round.prepare(ctx, targets, true)
	plan.Sources = append(plan.Sources, round.sources...)
	return plan, err
}

// CanReuseNativeCollection reports whether an age-limited native refresh can cover this run.
func (r *Resources) CanReuseNativeCollection() bool {
	return !r.syncsInventory() && len(r.producerSources()) == 0
}
