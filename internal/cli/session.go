package cli

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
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

func selectDevices(cmd *cobra.Command, args []string) (selection, error) {
	var s selection
	var err error
	s.positional, err = device.ParseSelector(args...)
	if err != nil {
		return s, invalid("无效的设备选择器：%w", err)
	}
	s.flags, err = ncli.DeviceSelector(cmd)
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
	v        *workflow.View
	r        *bootstrap.Resources
	clk      clock
	devs     []*swtele.Device
	q        query.Context
	selected bool
	runtime  bool
}

type queryFreshness struct {
	Tables      []workflow.TableEvidence `json:"tables,omitempty"`
	Expired     []string                 `json:"expired_batches,omitempty"`
	Mode        string                   `json:"mode"`
	Environment string                   `json:"environment,omitempty"`
	Batch       string                   `json:"batch,omitempty"`
	Comparison  string                   `json:"comparison_batch,omitempty"`
	Gaps        []findingGap             `json:"not_comparable,omitempty"`
	Devices     []cache.Freshness        `json:"devices"`
}

func (a *app) writeQuery(result any) error {
	return a.invocation.WriteResult(result, a.freshness)
}

func (a *app) session(cmd *cobra.Command, args []string, withPrev bool) (*session, error) {
	sel, err := selectDevices(cmd, args)
	if err != nil {
		return nil, err
	}
	ctx := cmd.Context()
	sp := a.refresh[cmd]
	r, err := a.openResources(ctx, bootstrap.Settings{Query: true, Pinned: a.batch != "", ReadOnly: sp == nil || (!sp.collect && !sp.live)})
	if err != nil {
		return nil, err
	}
	s := &session{r: r, clk: clock{loc: r.Location}, selected: !sel.positional.Empty() || !sel.flags.Empty()}
	if sp != nil && sp.collect {
		return a.collectSession(cmd, s, sel, sp, withPrev)
	}
	if r.Environment != nil && a.batch == "" && sp != nil {
		return a.runtimeSession(cmd, s, sel, sp, withPrev)
	}
	v, err := s.openView(cmd, sel, sp != nil && sp.live, a.batch, withPrev, a.json)
	if err != nil {
		return nil, friendly(err)
	}
	s.setView(v)
	s.selectLedger(sel)
	gaps := s.missingDevices(sel)
	if len(s.devs) == 0 {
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
		s.setView(s.v.ForDevices(s.devs, nil))
	}
	if len(gaps) > 0 || selectedEvidenceIncomplete(s, sp) {
		a.readErr = errors.Join(a.readErr, errors.New("所选设备的证据不完整"))
	}
	if a.json && (sp == nil || !sp.live) {
		a.freshness = ledgerFreshness(s, s.devs, sp)
		a.freshness.Devices = append(a.freshness.Devices, gaps...)
	}
	return s, nil
}

func (s *session) openView(cmd *cobra.Command, sel selection, live bool, batch string, withPrev, json bool) (*workflow.View, error) {
	switch cmd.Name() {
	case "path", "locate", "access":
		if !live && !withPrev {
			return s.addressView(cmd, batch)
		}
	}
	if s.selected && !live {
		if scope, whole := indexedSelection(cmd, sel, json); !whole {
			return s.r.App.OpenSelected(cmd.Context(), batch, withPrev, scope)
		}
	}
	return s.r.App.Open(cmd.Context(), batch, withPrev)
}

// addressView pins both the wired and external evidence to one publication.
func (s *session) addressView(cmd *cobra.Command, batch string) (*workflow.View, error) {
	ctx := cmd.Context()
	if batch == "" {
		id, err := s.r.App.Ledgers.Latest(ctx)
		if errors.Is(err, ledger.ErrNoBatch) {
			row, ok, lookup := s.r.Archive().SelectBatch(ctx, "", time.Time{})
			if lookup != nil {
				return nil, lookup
			}
			if ok {
				id, err = row.Batch, nil
			}
		}
		if err != nil {
			return nil, err
		}
		batch = id
	}
	m, err := s.r.PublicationManifest(ctx, batch)
	if err != nil {
		return nil, err
	}
	targets, err := s.addressTargets(ctx, m, cmd.Flags().Args())
	if err != nil {
		return nil, err
	}
	v, err := s.r.AddressView(ctx, m, targets)
	if errors.Is(err, ledger.ErrNoBatch) {
		return s.r.App.Open(ctx, batch, false)
	}
	return v, err
}

func (s *session) addressTargets(ctx context.Context, m ledger.Manifest, args []string) ([]string, error) {
	targets := slices.Clone(args)
	if m.ExternalDigest != "" {
		for _, q := range args {
			ext, err := findExternal(ctx, s.r, m, q, overlay.Scope{}, 0)
			if err != nil {
				return nil, err
			}
			for _, match := range ext.Matches {
				if match.MAC != "" {
					targets = append(targets, match.MAC)
				}
				for _, ap := range match.APs {
					if ap.MAC != "" {
						targets = append(targets, ap.MAC)
					}
				}
			}
		}
	}
	return targets, nil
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
		out.PeerHops = max(1, hops)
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
	for _, d := range s.devs {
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
	}
	return false
}

func (s *session) setView(v *workflow.View) {
	s.v = v
	s.q = query.Context{Ledger: v.Ledger, Graph: v.Graph, Prev: v.Prev}
}

func (a *app) runtimeSession(cmd *cobra.Command, s *session, sel selection, sp *refreshSpec, withPrev bool) (*session, error) {
	targets := sel.inventory(s.r.Inventory)
	if len(targets) == 0 {
		return nil, errors.New("当前环境清单中没有匹配的受支持设备")
	}
	mode := cache.ModeAuto
	switch {
	case a.offline:
		mode = cache.ModeOffline
	case sp.live:
		mode = cache.ModeLive
		if len(targets) > maxRefresh {
			return nil, invalid("将实时采集 %d 台设备，超过 %d 台上限，请缩小选择范围", len(targets), maxRefresh)
		}
	}
	ctx := cmd.Context()
	devs, receipts, err := s.r.ReadRuntime(ctx, targets, sp.dims, mode, a.env.Now)
	a.freshness = &queryFreshness{Mode: string(mode), Environment: s.r.Environment.Name, Devices: receipts}
	if err != nil {
		if len(devs) == 0 {
			if a.json {
				err = errors.Join(err, a.writeQuery(nil))
			}
			return nil, err
		}
		a.readErr = err
	}
	l := ledger.New(string(mode), a.env.Now().UTC(), devs)
	v := &workflow.View{Ledger: l, Graph: topology.Build(l)}
	if withPrev && mode != cache.ModeLive {
		// A previous ledger is only a comparison sample, never a source of
		// current devices or evidence. A new environment has no baseline.
		prev, err := a.runtimeBaseline(cmd, s, targets)
		if err != nil && !errors.Is(err, ledger.ErrNoBatch) && !errors.Is(err, ledger.ErrRebuildRequired) {
			return nil, err
		}
		if prev != nil {
			v = v.WithPrevious(prev)
			a.freshness.Comparison = prev.Manifest.Batch
		}
	}
	s.setView(v.ForDevices(devs, s.r.Inventory.All()))
	s.devs, s.runtime = s.v.Ledger.Devices(), true
	return s, nil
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
	out := &queryFreshness{Mode: "ledger", Batch: v.Ledger.Batch}
	if s.r.Environment != nil {
		out.Environment = s.r.Environment.Name
	}
	if v.Prev != nil {
		out.Comparison = v.Prev.Batch
	}
	source := cache.SourceStored
	if sp != nil && sp.live {
		out.Mode, out.Batch, source = string(cache.ModeLive), "", cache.SourceCollected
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
			rec.Stored = source == cache.SourceStored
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

// collectionSelectors intersects the flags with positional selectors before collection.
func collectionSelectors(cmd *cobra.Command, args []string, inv *device.Inventory) (device.Selector, error) {
	sel, err := selectDevices(cmd, args)
	if err != nil || sel.flags.Empty() {
		return sel.positional, err
	}
	if sel.positional.Empty() {
		return sel.flags, nil
	}
	var hosts []string
	for _, d := range sel.inventory(inv) {
		hosts = append(hosts, d.Mgmt.String())
	}
	if len(hosts) == 0 {
		return device.Selector{}, errors.New("清单中没有匹配的受支持设备")
	}
	return device.ParseSelector(hosts...)
}
