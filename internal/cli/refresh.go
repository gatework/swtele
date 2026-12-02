package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/cache"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/locate"
)

// maxRefresh bounds a refresh from an analysis command; a whole-fleet
// collection is swtele collect.
const maxRefresh = 50

// refreshSpec is what an analysis command collects again on --refresh:
// the dimensions it reads, and the devices beyond the selection its
// answer depends on.
type refreshSpec struct {
	dims    []evidence.Dimension
	related func(s *session, args []string) []*swtele.Device
	collect bool
	live    bool
	on      bool
	maxAge  string
}

// Dimension sets of the analyses.
var (
	dimsAll      []evidence.Dimension // every dimension of the profile
	dimsPorts    = []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates, swtele.DimOptics, swtele.DimNeighbors, swtele.DimMAC, swtele.DimAggregates, swtele.DimARP, swtele.DimOpticsInv, swtele.DimFlap}
	dimsErrors   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates}
	dimsOptics   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimOptics, swtele.DimOpticsInv}
	dimsTopology = []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimStack}
	dimsLocate   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimARP, swtele.DimMAC, swtele.DimAddresses}
	dimsPath     = slices.Concat(dimsLocate, []evidence.Dimension{swtele.DimCounters, swtele.DimOptics})
	dimsSystem   = []evidence.Dimension{swtele.DimSystem}
	dimsCapacity = []evidence.Dimension{swtele.DimInterfaces, swtele.DimRates, swtele.DimFlap}
	dimsFlap     = []evidence.Dimension{swtele.DimInterfaces, swtele.DimFlap, swtele.DimLogs, swtele.DimCounters}
	dimsHealth   = []evidence.Dimension{swtele.DimSystem, swtele.DimCPU, swtele.DimMemory, swtele.DimEnvironment, swtele.DimStack, swtele.DimMAD, swtele.DimAggregates, swtele.DimOSPF, swtele.DimBGP, swtele.DimSTP, swtele.DimInterfaces}
)

// refreshable adds --refresh and --max-age to cmd.
func (a *app) refreshable(cmd *cobra.Command, dims []evidence.Dimension, related func(*session, []string) []*swtele.Device) *cobra.Command {
	sp := &refreshSpec{dims: dims, related: related}
	cmd.Flags().BoolVar(&sp.collect, "collect", false, "按设备清单采集查询所需维度并保存台账")
	cmd.Flags().BoolVar(&sp.live, "live", false, "仅使用本次联机采集的运行数据")
	cmd.Flags().BoolVar(&sp.on, "refresh", false, flagRefresh)
	cmd.Flags().StringVar(&sp.maxAge, "max-age", "", flagMaxAge)
	cmd.MarkFlagsMutuallyExclusive("live", "refresh", "collect")
	cmd.MarkFlagsMutuallyExclusive("live", "max-age")
	if a.refresh == nil {
		a.refresh = map[*cobra.Command]*refreshSpec{}
	}
	a.refresh[cmd] = sp
	return selectable(cmd)
}

// neighbors is the related set of topology views: the managed one-hop
// neighbors of the selection.
func neighbors(s *session, _ []string) []*swtele.Device { return expand(s, 1) }

// endpointDevices is the related set of locate and path: the gateways,
// ARP holders and switches the current batch places the queries on.
func endpointDevices(s *session, args []string) []*swtele.Device {
	x := locate.New(s.v.Ledger, s.v.Graph, locate.Options{TrunkLimit: s.r.Config.TrunkLimit})
	var out []*swtele.Device
	add := func(mgmt string) {
		if d := s.v.Ledger.Device(mgmt); d != nil && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	for _, q := range args {
		l := x.Locate(q)
		for _, g := range append(append([]locate.Gateway(nil), l.Gateways...), l.Seen...) {
			add(g.Mgmt)
		}
		for _, ports := range [][]locate.Port{l.Access, l.Candidates, l.Path} {
			for _, p := range ports {
				add(p.Mgmt)
			}
		}
		if l.Device != "" {
			add(l.Device)
		}
	}
	return out
}

// applyRefresh collects the command's dimensions of the session's
// devices again when --refresh or --max-age asks, and moves the session
// to the new batch.
func (a *app) applyRefresh(cmd *cobra.Command, s *session, args []string) error {
	sp := a.refresh[cmd]
	if sp == nil || !sp.live && !sp.on && sp.maxAge == "" {
		return nil
	}
	maxAge, err := parseAge(sp.maxAge)
	if err != nil {
		return err
	}
	var targets []*swtele.Device
	if s.selected {
		targets = slices.Clone(s.devs)
	} else if sp.related != nil {
		for _, d := range sp.related(s, args) {
			if !slices.Contains(targets, d) {
				targets = append(targets, d)
			}
		}
	}
	switch {
	case len(targets) == 0:
		return invalid("刷新需要用选择器指定设备；全网采集请用 swtele collect")
	case len(targets) > maxRefresh:
		return invalid("将刷新 %d 台设备，超过 %d 台上限；请缩小选择范围，或用 swtele collect 全量采集", len(targets), maxRefresh)
	}
	if sp.live {
		v, err := s.r.App.Live(cmd.Context(), targets, sp.dims)
		if v == nil {
			return err
		}
		a.readErr = err
		s.replaceView(v)
		if a.json {
			a.freshness = ledgerFreshness(s, targets, sp)
		}
		return nil
	}
	cfg, _, err := a.configs(cmd.Context(), s.r, "")
	if err != nil {
		return err
	}
	res, nv, err := s.r.App.Refresh(cmd.Context(), s.v, workflow.RefreshRequest{Devices: targets, Dims: sp.dims, MaxAge: maxAge, Configs: cfg})
	switch {
	case err != nil && res.Batch != "":
		return a.publishedError(err, nil, &res)
	case errors.Is(err, workflow.ErrNoSource):
		return fmt.Errorf("无法核验父批次回显，%d 台设备沿用原批次：%w", len(res.Failed), err)
	case errors.Is(err, workflow.ErrNoRefresher):
		return invalid("刷新需要在线采集：请在配置中设置 inventory，并在 ~/.gatework/.env 提供设备凭据")
	case errors.Is(err, bootstrap.ErrNoCredentials):
		return invalid("缺少设备凭据，未连接任何设备：%w", err)
	case err != nil:
		return fmt.Errorf("刷新失败：%w", err)
	}
	a.refreshNote(res, maxAge > 0)
	if len(res.Failed) != 0 {
		a.readErr = fmt.Errorf("刷新失败：%d 台设备", len(res.Failed))
	}
	if nv == s.v {
		return nil
	}
	s.replaceView(nv)
	return nil
}

func (s *session) replaceView(nv *workflow.View) {
	keep := map[string]bool{}
	for _, d := range s.devs {
		keep[d.Identity.Mgmt.String()] = true
	}
	s.setView(nv)
	s.devs = slices.DeleteFunc(nv.Ledger.Devices(), func(d *swtele.Device) bool { return !keep[d.Identity.Mgmt.String()] })
}

// refreshNote tells on stderr what was collected, so that table output
// on stdout stays clean.
func (a *app) refreshNote(res workflow.RefreshResult, maxAge bool) {
	w := a.env.Stderr
	if res.Batch == "" {
		fmt.Fprintf(w, "数据均在 --max-age 内，未刷新（%d 台）\n", len(res.Fresh))
		return
	}
	line := fmt.Sprintf("已刷新 %d 台（%s），生成批次 %s", len(res.Refreshed), strings.Join(res.Refreshed, "、"), res.Batch)
	if maxAge && len(res.Fresh) > 0 {
		line += fmt.Sprintf("；%d 台在 --max-age 内沿用", len(res.Fresh))
	}
	if len(res.Failed) > 0 {
		line += fmt.Sprintf("；%d 台失败沿用旧数据（%s）", len(res.Failed), strings.Join(res.Failed, "、"))
	}
	fmt.Fprintln(w, line)
}

// collectSession derives a saved batch from explicitly selected inventory targets.
// Topology neighbors can contribute context but never expand the dial list.
func (a *app) collectSession(cmd *cobra.Command, s *session, sel selection, sp *refreshSpec, withPrev bool) (*session, error) {
	ctx := cmd.Context()
	app := s.r.App
	if app.Refresher == nil {
		return nil, invalid("采集需要 inventory 设备清单和设备凭据")
	}
	age, err := parseAge(sp.maxAge)
	if err != nil {
		return nil, err
	}
	base, err := app.CollectionBase(ctx, withPrev)
	if err != nil {
		return nil, err
	}
	ids, err := app.Refresher.Targets(sel.flags, base.Ledger)
	if err != nil {
		return nil, err
	}
	var targets []*swtele.Device
	for _, id := range ids {
		d := base.Ledger.ByMgmt(id.Mgmt)
		if !d.Matches(sel.positional, id) {
			continue
		}
		if d == nil {
			d = swtele.New(id, time.Time{})
		}
		targets = append(targets, d)
	}
	if len(targets) == 0 {
		return nil, errors.New("设备清单没有匹配的采集目标")
	}
	cfg, _, err := a.configs(ctx, s.r, "")
	if err != nil {
		return nil, err
	}
	res, v, err := app.Refresh(ctx, base, workflow.RefreshRequest{Devices: targets, Dims: sp.dims, MaxAge: age, Configs: cfg, Inventory: true})
	if err != nil && res.Batch != "" {
		return nil, a.publishedError(err, nil, &res)
	}
	if err != nil && len(res.Current) == 0 {
		return nil, err
	}
	if err != nil && res.Batch == "" {
		v = base.Transient(res.Current)
	}
	a.readErr = err
	if len(res.Partial)+len(res.Failed) > 0 {
		a.readErr = errors.Join(a.readErr, errors.New("所选设备的采集证据不完整"))
	}
	a.freshness = &queryFreshness{Mode: "collect", Batch: res.Batch}
	for _, rc := range res.Receipts {
		a.freshness.Devices = append(a.freshness.Devices, cache.Freshness{Device: rc.Device, Receipt: &rc, Failure: rc.Failure})
	}
	s.setView(v.ForDevices(res.Current, s.r.Inventory.All()))
	s.devs = s.v.Ledger.Devices()
	return s, nil
}
