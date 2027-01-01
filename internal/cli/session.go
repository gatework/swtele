package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/topology"
)

// Positional selectors and --select each narrow the other. In particular,
// endpoint arguments to locate/path never become device addresses to dial.
type selection struct{ positional, flags device.Selector }

func selectable(cmd *cobra.Command) *cobra.Command {
	cmd.Flags().StringArray("select", nil, "设备选择器，可重复")
	return cmd
}

func deviceSelector(cmd *cobra.Command) (device.Selector, error) {
	sel, err := ncli.DeviceSelector(cmd)
	return sel.WithPlatformKey(swtele.PlatformKey), err
}

func selectDevices(cmd *cobra.Command, args []string) (selection, error) {
	var s selection
	var err error
	s.positional, err = device.ParseSelector(args...)
	if err != nil {
		return s, invalid("无效的设备选择器：%w", err)
	}
	s.positional = s.positional.WithPlatformKey(swtele.PlatformKey)
	s.flags, err = deviceSelector(cmd)
	if err != nil {
		return s, invalid("无效的设备选择器：%w", err)
	}
	return s, nil
}

func (s selection) inventory(inv *device.Inventory) []device.Device {
	return slices.DeleteFunc(inv.Select(s.flags), func(d device.Device) bool {
		return !s.positional.Match(d) || !bootstrap.SupportsTelemetry(d)
	})
}

type session struct {
	sources  bootstrap.AddressObservations
	v        *workflow.View
	r        *bootstrap.Resources
	clk      clock
	devs     []*swtele.Device
	q        query.Context
	selected bool
	runtime  bool
}

type queryFreshness struct {
	CollectionID           string                    `json:"collection_id,omitempty"`
	ProjectionStatus       string                    `json:"projection_status,omitempty"`
	PeerTables             []query.PeerTableEvidence `json:"peer_tables,omitempty"`
	Tables                 []history.TableEvidence   `json:"tables,omitempty"`
	Expired                []string                  `json:"expired_batches,omitempty"`
	Assessment             *ruleCoverage             `json:"assessment,omitempty"`
	Mode                   string                    `json:"mode"`
	Environment            string                    `json:"environment,omitempty"`
	Batch                  string                    `json:"batch,omitempty"`
	Comparison             string                    `json:"comparison_batch,omitempty"`
	ComparisonCollectionID string                    `json:"comparison_collection_id,omitempty"`
	ComparisonState        string                    `json:"comparison_status,omitempty"`
	Gaps                   []findingGap              `json:"not_comparable,omitempty"`
	Devices                []cache.Freshness         `json:"devices"`
}

func (a *app) writeQuery(result any) error {
	if a.freshness == nil {
		return a.writeQueryEvidence(result, nil)
	}
	return a.writeQueryEvidence(result, a.freshness)
}

func (a *app) writeQueryEvidence(result, evidence any) error {
	state, ok := result.(interface{ ResultStatus() string })
	if !ok || state.ResultStatus() != "partial" || a.historicalQuery || a.batch != "" || a.freshness == nil || len(a.freshness.Devices) == 0 || len(a.freshness.Devices) > maxRefresh {
		return a.invocation.WriteResult(result, evidence)
	}
	if rows, ok := result.(locations); ok && slices.ContainsFunc(rows, func(row located) bool {
		return row.ScopeAmbiguous || row.Confidence == locate.Ambiguous
	}) {
		return a.invocation.WriteResult(result, evidence)
	}
	// Keep previews inside the observed scope. A historical query or an
	// unknown scope must never suggest previewing today's entire inventory.
	selectors := make([]string, 0, len(a.freshness.Devices))
	for _, member := range a.freshness.Devices {
		if !member.Device.Mgmt.IsValid() {
			return a.invocation.WriteResult(result, evidence)
		}
		selectors = append(selectors, "ip="+member.Device.Mgmt.String())
	}
	slices.Sort(selectors)
	// The shared outcome writer extracts follow-up actions from a wire document.
	// Preserve the original precision of counters and durations.
	details := map[string]any{}
	args := map[string]any{"select": slices.Compact(selectors)}
	if evidence != nil {
		body, err := json.Marshal(evidence)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err = dec.Decode(&details); err != nil {
			return err
		}
	}
	if a.freshness.Environment != "" && a.env.boundEnvironment == nil {
		args["environment"] = a.freshness.Environment
	}
	details["next_action"] = map[string]any{"operation": "swtele.collect.preview", "arguments": args}
	return a.invocation.WriteResult(result, details)
}

func (a *app) requirePreviousSample(missing bool) {
	if missing && a.freshness != nil {
		a.freshness.ComparisonState = "previous_sample_required"
	}
}

func (a *app) session(cmd *cobra.Command, args []string, withPrev bool) (*session, error) {
	return a.querySession(cmd, args, withPrev, nil)
}

func (a *app) queryResources(ctx context.Context, sp *refreshSpec) (*bootstrap.Resources, error) {
	published := a.batch != "" || !a.offline && (sp == nil || !sp.live && !sp.collect)
	readOnly := sp == nil || (!sp.collect && (!sp.live || sp.routeFamily != ""))
	return a.openResources(ctx, bootstrap.Settings{Query: true, Pinned: published, ReadOnly: readOnly})
}

func (sp *refreshSpec) needsTargets() bool {
	return sp != nil && (sp.collect || sp.live)
}

func (s selection) positive(cmd *cobra.Command) bool {
	return !s.positional.Empty() || cmd.Flags().Changed("select")
}

func (a *app) querySession(cmd *cobra.Command, args []string, withPrev bool, targets []string) (*session, error) {
	sel, err := selectDevices(cmd, args)
	if err != nil {
		return nil, err
	}
	ctx := cmd.Context()
	sp := a.refresh[cmd]
	if sp.needsTargets() && !sel.positive(cmd) {
		return nil, invalid("在线查询需要指定设备，整网采集请用 swtele collect --all")
	}
	r, err := a.queryResources(ctx, sp)
	if err != nil {
		return nil, err
	}
	s := &session{r: r, clk: clock{loc: r.Location}, selected: !sel.positional.Empty() || !sel.flags.Empty()}
	if sp != nil && sp.collect {
		return a.collectSession(cmd, s, sel, sp, withPrev)
	}
	current, err := a.usesRuntime(ctx, r, sp)
	if err != nil {
		return nil, err
	}
	if current {
		return a.runtimeSession(cmd, s, sel, sp, withPrev)
	}
	v, err := s.openView(cmd, sel, sp, a.batch, withPrev, a.json, targets)
	if err != nil {
		if a.batch != "" && errors.Is(err, ledger.ErrNoBatch) {
			return nil, fmt.Errorf("找不到台账批次 %q，请用 swtele ledger list 查看已有批次：%w", a.batch, err)
		}
		return nil, friendly(err)
	}
	s.setView(v)
	s.selectLedger(sel)
	gaps := s.queryGaps(sel, sp)
	versionGaps := sp != nil && sp.versionDetails && len(gaps) > 0
	if len(s.devs) == 0 && !versionGaps {
		err := errors.New("台账中没有匹配的设备观测")
		if a.json && len(gaps) > 0 {
			a.freshness = ledgerFreshness(s, nil, sp)
			a.freshness.Devices = gaps
			return nil, errors.Join(err, a.writeQuery(nil))
		}
		return nil, err
	}
	if err := a.readLive(cmd, s, cmd.Flags().Args()); err != nil {
		return nil, err
	}
	if cmd.Flags().Changed("exclude") || (!sel.flags.Empty() && (cmd.Name() == "locate" || cmd.Name() == "path" || cmd.Name() == "topology" || cmd.Name() == "access" || cmd.Name() == "map")) {
		// Whole-ledger analyses (locate, path, topology) see the same scope.
		s.scopeToSelected()
	}
	if s.runtime {
		return s, nil
	}
	a.recordLedgerGaps(s, sp, len(gaps))
	if cmd.Name() == "duty" {
		a.freshness = &queryFreshness{Batch: v.Ledger.Batch}
	} else if a.json && (sp == nil || !sp.live) {
		a.freshness = ledgerFreshness(s, s.devs, sp)
		a.freshness.Devices = append(a.freshness.Devices, gaps...)
	}
	if versionGaps {
		s.devs = inventoryAssets(s.devs, gaps, true, false)
		slices.SortFunc(s.devs, func(a, b *swtele.Device) int { return a.Identity.Mgmt.Compare(b.Identity.Mgmt) })
	}
	return s, nil
}

// Only explicit live reads, or explicit offline reads without a publication,
// consult the runtime command cache. Ordinary analysis stays on one ledger.
func (a *app) usesRuntime(ctx context.Context, r *bootstrap.Resources, sp *refreshSpec) (bool, error) {
	if a.batch != "" || sp == nil {
		return false, nil
	}
	if sp.live {
		return r.Environment != nil || sp.routeFamily != "" || slices.Equal(sp.dims, []evidence.Dimension{swtele.DimVersion}), nil
	}
	if !a.offline || r.Environment == nil && sp.routeFamily == "" {
		return false, nil
	}
	_, err := r.App.Ledgers.Latest(ctx)
	if errors.Is(err, ledger.ErrMissingLatest) {
		// An explicit offline read may still show the command cache. Report
		// the lost publication and never use it as a comparison baseline.
		a.readErr = errors.Join(a.readErr, err)
		return true, nil
	}
	if errors.Is(err, ledger.ErrNoBatch) {
		return true, nil
	}
	return false, err
}

func (s *session) openView(cmd *cobra.Command, sel selection, sp *refreshSpec, batch string, withPrev, json bool, targets []string) (*workflow.View, error) {
	live := sp != nil && sp.live
	if sp != nil && sp.routeTarget.IsValid() && !live {
		var filter *ledger.Selection
		if s.selected {
			scope, _ := indexedSelection(cmd, sel, json)
			filter = &scope
		}
		return s.r.RouteView(cmd.Context(), batch, sp.routeTarget, sp.routeVRF, filter)
	}
	if (len(targets) > 0 || cmd.Name() == "endpoints") && !live {
		v, sources, err := s.r.Archive().PathView(cmd.Context(), batch, time.Time{}, targets, withPrev)
		s.sources = sources
		return v, err
	}
	if s.selected && !live {
		if scope, whole := indexedSelection(cmd, sel, json); !whole {
			return s.r.App.OpenSelected(cmd.Context(), batch, withPrev, scope)
		}
	}
	return s.r.App.Open(cmd.Context(), batch, withPrev)
}

// Endpoint and path joins can depend on ARP/FDB tables anywhere in the fleet.
// Other graph-based reports need only the selected devices and their direct peers.
func indexedSelection(cmd *cobra.Command, sel selection, json bool) (ledger.Selection, bool) {
	out := ledger.Selection{Selectors: []device.Selector{sel.positional, sel.flags}}
	if cmd.Parent().Name() == "assets" {
		return out, false
	}
	switch cmd.Name() {
	case "path", "locate", "endpoints", "discover":
		return out, true
	case "topology":
		hops, _ := cmd.Flags().GetInt("hops")
		// Displaying links of the expanded devices also needs their immediate peers.
		out.PeerHops = min(max(0, hops), math.MaxInt-1) + 1
		return out, false
	case "port":
		if cmd.Flags().Changed("port") && !json {
			return out, true
		}
	case "optics", "trend":
		return out, false
	case "device":
		if json {
			return out, false
		}
	}
	out.PeerHops = 1
	return out, false
}

func (s *session) selectLedger(sel selection) {
	s.devs = slices.DeleteFunc(s.v.Ledger.Select(sel.positional), func(d *swtele.Device) bool { return !d.Matches(sel.flags, d.Identity) })
}

func (s *session) missingDevices(sel selection) []cache.Freshness {
	var out []cache.Freshness
	failed := slices.Concat(s.v.Manifest.Failed, s.v.Manifest.Unsupported)
	slices.Sort(failed)
	for _, h := range slices.Compact(failed) {
		ip, err := netip.ParseAddr(h)
		if err != nil || s.v.Ledger.ByMgmt(ip) != nil {
			continue
		}
		id, ok := s.v.Manifest.Unavailable[h]
		if !ok {
			id = device.Device{ID: h, Mgmt: ip}
		}
		if !sel.positional.Match(id) || !sel.flags.Match(id) {
			continue
		}
		code := failure.CodeIncomplete
		if slices.Contains(s.v.Manifest.Unsupported, h) {
			code = failure.CodeUnsupported
		}
		rc := &cache.Receipt{Device: id, Source: cache.SourceUnavailable, Failure: code}
		out = append(out, cache.Freshness{Device: id, Receipt: rc, Failure: code})
	}
	return out
}

func selectedEvidenceIncomplete(s *session, sp *refreshSpec) bool {
	return slices.ContainsFunc(s.devs, func(d *swtele.Device) bool { return s.deviceEvidenceIncomplete(d, sp) })
}

func (s *session) deviceEvidenceIncomplete(d *swtele.Device, sp *refreshSpec) bool {
	if slices.Contains(s.v.Manifest.Failed, d.Identity.Mgmt.String()) {
		return true
	}
	var dims []evidence.Dimension
	if sp != nil {
		dims = sp.dims
	}
	for _, k := range s.r.App.QueryDimensions(d, dims) {
		status := d.Coverage.Status(k)
		if status == evidence.StatusPartial || status == evidence.StatusFailed {
			return true
		}
	}
	return false
}

type ledgerCoverageError struct{ incomplete, total int }

func (*ledgerCoverageError) Error() string { return "所选设备的证据不完整" }

func (a *app) recordLedgerGaps(s *session, sp *refreshSpec, missing int) {
	// The landing summary and route lookups display an exact coverage
	// count. Never fold a separate operational error into that count.
	if a.readErr != nil || !a.summary && (sp == nil || sp.routeFamily == "") {
		if missing > 0 || selectedEvidenceIncomplete(s, sp) {
			a.readErr = errors.Join(a.readErr, errors.New("所选设备的证据不完整"))
		}
		return
	}
	gaps := &ledgerCoverageError{incomplete: missing, total: missing + len(s.devs)}
	for _, d := range s.devs {
		if s.deviceEvidenceIncomplete(d, sp) {
			gaps.incomplete++
		}
	}
	if gaps.incomplete > 0 {
		a.readErr = gaps
	}
}

func (s *session) scopeToSelected() {
	s.setView(s.v.ForDevices(s.devs, nil))
	s.devs = s.v.Ledger.Devices()
}

func (s *session) setView(v *workflow.View) {
	s.v = v
	s.q = query.Context{Ledger: v.Ledger, Graph: v.Graph, Prev: v.Prev}
}

// A valid top-level prefix answers the LPM query even when some devices or
// interface observations are missing. Keep joined operational errors intact.
func (a *app) routeCoverageWarning(cmd *cobra.Command, confirmed bool, format string) {
	output := a.outputFormat(format)
	if output != "table" && output != "text" {
		return
	}
	if err := cmd.Context().Err(); err != nil {
		if !errors.Is(a.readErr, err) {
			a.readErr = errors.Join(a.readErr, err)
		}
		return
	}
	if !confirmed {
		return
	}
	var incomplete, total int
	switch gaps := a.readErr.(type) { //nolint:errorlint // A joined operational error must keep its exit status.
	case *bootstrap.RuntimeCoverageError:
		if gaps.Unwrap() != nil || a.freshness == nil || slices.ContainsFunc(a.freshness.Devices, runtimeFault) {
			return
		}
		incomplete, total = gaps.Incomplete, gaps.Total
	case *ledgerCoverageError:
		incomplete, total = gaps.incomplete, gaps.total
	default:
		return
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "提示：%d/%d 台设备的采集证据不完整。\n", incomplete, total)
	a.readErr = nil
}

func runtimeFault(f cache.Freshness) bool {
	if (f.Receipt != nil && f.Receipt.StorageFailure != "") || (f.Attempt != nil && f.Attempt.StorageFailure != "") {
		return true
	}
	return slices.Contains([]failure.Code{failure.CodeCancelled, failure.CodeStorage, failure.CodeInternal, failure.CodeInvalid, failure.CodeDrifted, failure.CodeProtocol}, f.Failure)
}

func (a *app) runtimeMode(s *session, sp *refreshSpec, targets int) (cache.Mode, error) {
	if a.offline {
		return cache.ModeOffline, nil
	}
	if !sp.live {
		return cache.ModeOffline, nil
	}
	if s.r.Environment == nil && !s.selected && slices.Contains(sp.dims, swtele.DimVersion) {
		return "", invalid("实时版本查询需要指定设备；全网采集请用 swtele collect --all")
	}
	if targets > maxRefresh {
		return "", invalid("将实时采集 %d 台设备，超过 %d 台上限，请缩小选择范围", targets, maxRefresh)
	}
	return cache.ModeLive, nil
}

func (a *app) runtimeSession(cmd *cobra.Command, s *session, sel selection, sp *refreshSpec, withPrev bool) (*session, error) {
	targets := sel.inventory(s.r.Inventory)
	if len(targets) == 0 {
		if sp.routeFamily != "" && s.r.Inventory.Len() == 0 {
			return nil, errors.New("缺少采集设备清单，请在 swtele.yml 设置 inventory 或用 --environment 选择已配置的环境")
		}
		return nil, errors.New("设备清单中没有匹配的设备")
	}
	mode, err := a.runtimeMode(s, sp, len(targets))
	if err != nil {
		return nil, err
	}
	if err := a.readRuntimeTargets(cmd, s, sp, targets, mode, withPrev); err != nil {
		return nil, err
	}
	return s, nil
}

func (a *app) readRuntimeTargets(cmd *cobra.Command, s *session, sp *refreshSpec, targets []device.Device, mode cache.Mode, withPrev bool) error {
	ctx := cmd.Context()
	if sp.routeFamily != "" && mode != cache.ModeOffline && !a.json && !a.quiet {
		fmt.Fprintf(cmd.ErrOrStderr(), "正在检查 %d 台清单设备的路由和接口数据，%s。\n", len(targets), runtimeCollectionNote(mode))
	}
	devs, receipts, err := s.r.ReadRuntime(ctx, targets, sp.dims, mode, a.env.Now, sp.routeFamily)
	a.freshness = &queryFreshness{Mode: string(mode), Devices: receipts}
	if s.r.Environment != nil {
		a.freshness.Environment = s.r.Environment.Name
	}
	if sp.inventoryAssets && ctx.Err() == nil {
		devs = inventoryAssets(devs, receipts, sp.versionDetails, mode == cache.ModeOffline)
	}
	if err != nil {
		if len(devs) == 0 {
			if sp.routeFamily != "" && ctx.Err() == nil {
				err = errors.Join(err, routeAcquisitionHint(mode, receipts))
			}
			if a.json {
				err = errors.Join(err, a.writeQuery(nil))
			}
			return err
		}
		// A partial route match can be a warning only when the coverage
		// error stands alone. Preserve that type for the route renderer.
		if a.readErr != nil {
			err = errors.Join(a.readErr, err)
		}
		a.readErr = err
	}
	v := &workflow.View{}
	s.r.Config.SetLocationPolicy(&v.Manifest)
	v.Ledger, v.Graph = runtimeTopology(string(mode), a.env.Now().UTC(), devs, s.r.Inventory.All())
	if withPrev && mode != cache.ModeLive && !errors.Is(a.readErr, ledger.ErrMissingLatest) {
		// A previous ledger is only a comparison sample, never a source of
		// current devices or evidence. A new environment has no baseline.
		prev, err := a.runtimeBaseline(cmd, s, targets)
		if err != nil && !errors.Is(err, ledger.ErrNoBatch) && !errors.Is(err, ledger.ErrRebuildRequired) {
			return err
		}
		if prev != nil {
			v = v.WithPrevious(prev)
			a.freshness.Comparison = prev.Manifest.Batch
			a.freshness.ComparisonCollectionID = prev.Manifest.CollectionID
		}
	}
	s.setView(v)
	s.devs, s.runtime = s.v.Ledger.Devices(), true
	return nil
}

func runtimeTopology(batch string, at time.Time, devs []*swtele.Device, inventory []device.Device) (*ledger.Ledger, *topology.Graph) {
	l := ledger.NewWithInventory(batch, at, devs, inventory)
	g := topology.Build(l)
	g.MarkUnobserved(l.KnownNeighbor)
	return l, g
}

// runtimeBaseline follows the identities selected from today's environment
// even if their inventory names or sites differed in the historical batch.
func (a *app) runtimeBaseline(cmd *cobra.Command, s *session, targets []device.Device) (*workflow.View, error) {
	scope, fleet := indexedSelection(cmd, selection{}, a.json)
	if !s.selected || fleet {
		return s.r.App.Open(cmd.Context(), "", false)
	}
	scope.Hosts = make(map[string]bool, len(targets))
	for _, d := range targets {
		scope.Hosts[d.Mgmt.String()] = true
	}
	return s.r.App.OpenSelected(cmd.Context(), "", false, scope)
}

// Ledger queries retain the original observation times across derived batches.
func ledgerFreshness(s *session, selected []*swtele.Device, sp *refreshSpec) *queryFreshness {
	v := s.v
	out := &queryFreshness{Mode: "ledger", Batch: v.Ledger.Batch, CollectionID: v.Manifest.CollectionID}
	if s.r.Environment != nil {
		out.Environment = s.r.Environment.Name
	}
	if v.Prev != nil {
		out.Comparison = v.Prev.Batch
		if prev := v.ComparisonBase(); prev != nil && prev.Manifest.Batch == out.Comparison {
			out.ComparisonCollectionID = prev.Manifest.CollectionID
		}
	}
	source := cache.SourceStored
	if sp != nil && sp.live {
		out.Mode, out.Batch, out.CollectionID, source = string(cache.ModeLive), "", "", cache.SourceCollected
	}
	for _, target := range selected {
		id := target.Identity
		rec := &cache.Receipt{Device: id, Source: source}
		f := cache.Freshness{Device: id, Receipt: rec}
		d := v.Ledger.ByMgmt(id.Mgmt)
		if d == nil {
			rec.Source, rec.Failure = cache.SourceUnavailable, failure.CodeIncomplete
		} else {
			var dims []evidence.Dimension
			if sp != nil {
				dims = sp.dims
			}
			stored := workflow.StoredReceipt(d, source, s.r.App.QueryDimensions(d, dims))
			*rec = stored
			for _, dr := range rec.Dimensions {
				if !dr.ObservedAt.IsZero() && (f.Oldest.IsZero() || dr.ObservedAt.Before(f.Oldest)) {
					f.Oldest = dr.ObservedAt
				}
			}
			if slices.Contains(v.Manifest.Failed, id.Mgmt.String()) {
				rec.Failure = failure.CodeIncomplete
			}
		}
		f.Failure = rec.Failure
		out.Devices = append(out.Devices, f)
	}
	return out
}
