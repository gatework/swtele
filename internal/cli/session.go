package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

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
	Mode        string            `json:"mode"`
	Environment string            `json:"environment,omitempty"`
	Batch       string            `json:"batch,omitempty"`
	Comparison  string            `json:"comparison_batch,omitempty"`
	Devices     []cache.Freshness `json:"devices"`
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
	r, err := a.loadResources(ctx, true)
	if err != nil {
		return nil, err
	}
	s := &session{r: r, clk: clock{loc: r.Location}, selected: !sel.positional.Empty() || !sel.flags.Empty()}
	sp := a.refresh[cmd]
	if sp != nil && sp.collect {
		return a.collectSession(cmd, s, sel, sp, withPrev)
	}
	derive := sp != nil && (sp.on || sp.maxAge != "")
	if r.Environment != nil && a.batch == "" && sp != nil && !derive {
		return a.runtimeSession(cmd, s, sel, sp, withPrev)
	}
	v, err := r.App.Open(ctx, a.batch, withPrev)
	if err != nil {
		return nil, friendly(err)
	}
	s.setView(v)
	missing := s.selectLedger(sel, derive)
	if len(s.devs) == 0 {
		return nil, errors.New("台账中没有匹配的设备")
	}
	if err := a.applyRefresh(cmd, s, cmd.Flags().Args()); err != nil {
		return nil, err
	}
	if cmd.Flags().Changed("exclude") || (!sel.flags.Empty() && (cmd.Name() == "locate" || cmd.Name() == "path" || cmd.Name() == "topology")) {
		// Whole-ledger analyses (locate, path, topology) see the same scope.
		s.setView(s.v.ForDevices(s.devs, nil))
	}
	if len(missing) > 0 {
		a.readErr = errors.Join(a.readErr, fmt.Errorf("%d 台所选设备缺少用于派生的父批次记录", len(missing)))
	}
	if selectedEvidenceIncomplete(s, sel, sp) {
		a.readErr = errors.Join(a.readErr, errors.New("所选设备的证据不完整"))
	}
	if a.json && (sp == nil || !sp.live) {
		a.freshness = ledgerFreshness(s, s.devs, sp)
		for _, d := range missing {
			rec := &cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}
			a.freshness.Devices = append(a.freshness.Devices, cache.Freshness{Device: d, Receipt: rec, Failure: rec.Failure})
		}
	}
	return s, nil
}

// selectLedger keeps an explicitly derived environment selection tied to the current inventory.
func (s *session) selectLedger(sel selection, derive bool) []device.Device {
	var missing []device.Device
	if s.r.Environment != nil && derive && s.selected {
		for _, d := range sel.inventory(s.r.Inventory) {
			if member := s.v.Ledger.ByMgmt(d.Mgmt); member != nil {
				s.devs = append(s.devs, member)
			} else {
				missing = append(missing, d)
			}
		}
	} else {
		s.devs = slices.DeleteFunc(s.v.Ledger.Select(sel.positional), func(d *swtele.Device) bool {
			id := d.Identity
			if id.ID == "" {
				id.ID = id.Mgmt.String()
			}
			return !d.Matches(sel.flags, id)
		})
	}
	return missing
}

func selectedEvidenceIncomplete(s *session, sel selection, sp *refreshSpec) bool {
	for _, h := range s.v.Manifest.Failed {
		addr, err := netip.ParseAddr(h)
		if err != nil {
			continue
		}
		d := s.v.Ledger.ByMgmt(addr)
		id, ok := s.r.Inventory.ByAddr(addr)
		if !ok {
			id = device.Device{Mgmt: addr}
		}
		if d.Matches(sel.positional, id) && d.Matches(sel.flags, id) {
			return true
		}
	}
	for _, d := range s.devs {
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
		prev, err := s.r.App.Open(ctx, "", false)
		if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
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

// Ledger queries report the stored observation times even when the batch was
// just derived. Only the legacy live view can claim a new collection here.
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

// collectionSelectors applies the same flags to the legacy collection port,
// which takes positional expressions. An empty selection must never widen it.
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
