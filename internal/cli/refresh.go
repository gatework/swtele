package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/locate"
)

// maxRefresh bounds a refresh from an analysis command; a whole-fleet
// collection is swtele collect.
const maxRefresh = workflow.MaxQueryRefresh

// refreshSpec describes the runtime evidence an analysis requires:
// the dimensions it reads, and the devices beyond the selection its
// answer depends on.
type refreshSpec struct {
	routeFamily     string
	routeTarget     netip.Prefix
	routeVRF        string
	inventoryAssets bool
	versionDetails  bool
	dims            []evidence.Dimension
	related         func(s *session, args []string) []*swtele.Device
	collect         bool
	live            bool
	maxAge          string
}

// Dimension sets of the analyses.
var (
	dimsAll      []evidence.Dimension // every dimension of the profile
	dimsPorts    = []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates, swtele.DimOptics, swtele.DimNeighbors, swtele.DimMAC, swtele.DimAggregates, swtele.DimARP, swtele.DimOpticsInv, swtele.DimFlap}
	dimsErrors   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimMAC, swtele.DimFlap, swtele.DimAddresses}
	dimsOptics   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimOptics, swtele.DimOpticsInv}
	dimsTopology = []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimStack, swtele.DimAddresses}
	dimsLocate   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimARP, swtele.DimMAC, swtele.DimAddresses}
	dimsRoute    = slices.Concat(dimsLocate, []evidence.Dimension{swtele.DimForwarding})
	dimsPath     = slices.Concat(dimsLocate, []evidence.Dimension{swtele.DimForwarding, swtele.DimCounters, swtele.DimOptics})
	dimsCapacity = []evidence.Dimension{swtele.DimInterfaces, swtele.DimRates, swtele.DimFlap}
	dimsFlap     = []evidence.Dimension{swtele.DimInterfaces, swtele.DimFlap, swtele.DimLogs, swtele.DimCounters}
	dimsHealth   = []evidence.Dimension{swtele.DimSystem, swtele.DimCPU, swtele.DimMemory, swtele.DimEnvironment, swtele.DimStack, swtele.DimMAD, swtele.DimAggregates, swtele.DimOSPF, swtele.DimBGP, swtele.DimSTP, swtele.DimInterfaces}
)

// refreshable exposes the runtime read and collection options of cmd.
func (a *app) refreshable(cmd *cobra.Command, dims []evidence.Dimension, related func(*session, []string) []*swtele.Device) *cobra.Command {
	sp := &refreshSpec{dims: dims, related: related}
	cmd.Flags().BoolVar(&sp.collect, "collect", false, "按设备清单采集查询所需维度并保存台账")
	cmd.Flags().Bool("verbose", false, "列出本次实际刷新的设备")
	cmd.Flags().BoolVar(&sp.live, "live", false, "仅使用本次联机采集的运行数据")
	cmd.Flags().StringVar(&sp.maxAge, "max-age", "", flagMaxAge)
	cmd.MarkFlagsMutuallyExclusive("live", "collect")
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
	x := locate.New(s.v.Ledger, s.v.Graph, s.v.LocationOptions())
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

// readLive obtains the selected observations for a live query outside a named environment.
func (a *app) readLive(cmd *cobra.Command, s *session, args []string) error {
	sp := a.refresh[cmd]
	if sp == nil || !sp.live {
		return nil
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
		return invalid("刷新需要用选择器指定设备；全网采集请用 swtele collect --all")
	case len(targets) > maxRefresh:
		return invalid("将刷新 %d 台设备，超过 %d 台上限；请缩小选择范围，或用 swtele collect --all 全量采集", len(targets), maxRefresh)
	}
	// A standalone live query starts with ledger identities. Do not dial a
	// replacement that has inherited a selected management address.
	ids := make([]device.Device, 0, len(targets))
	for _, d := range targets {
		id, ok := s.r.Inventory.ByAddr(d.Identity.Mgmt)
		if !ok {
			id = d.Identity
		} else if !d.SameObservation(id) {
			return invalid("设备 %s 的清单身份或视图已变更，请先采集新台账", d.Identity.Mgmt)
		}
		ids = append(ids, id)
	}
	return a.readRuntimeTargets(cmd, s, sp, ids, cache.ModeLive, false)
}

// refreshNote tells on stderr what was collected, so that table output
// on stdout stays clean.
func (a *app) refreshNote(res workflow.RefreshResult, maxAge, verbose bool) {
	w := a.env.Stderr
	if len(res.Failed) > 0 {
		fmt.Fprintf(w, "未取得本轮观测 %d 台（%s）\n", len(res.Failed), term.SingleLine(strings.Join(res.Failed, "、")))
	}
	if a.quiet || a.json {
		return
	}
	if res.Batch == "" {
		if len(res.Fresh) > 0 {
			fmt.Fprintf(w, "数据均在 --max-age 内，未刷新（%d 台）\n", len(res.Fresh))
		}
		return
	}
	fmt.Fprintf(w, "已刷新 %d 台，生成批次 %s\n", len(res.Refreshed), term.SingleLine(res.Batch))
	if maxAge && len(res.Fresh) > 0 {
		fmt.Fprintf(w, "复用有效期内的观测 %d 台\n", len(res.Fresh))
	}
	if verbose && len(res.Refreshed) > 0 {
		fmt.Fprintln(w, "刷新设备", term.SingleLine(strings.Join(res.Refreshed, "、")))
	}
}

// collectSession derives a saved batch from explicitly selected inventory targets.
// Topology neighbors can contribute context but never expand the dial list.
func (a *app) collectSession(cmd *cobra.Command, s *session, sel selection, sp *refreshSpec, withPrev bool) (*session, error) {
	age, err := parseAge(sp.maxAge)
	if err != nil {
		return nil, err
	}
	if cmd.Flags().Changed("max-age") && age <= 0 {
		return nil, invalid("--max-age 必须大于零")
	}
	return a.refreshSelection(cmd, s, sel, sp.dims, age, withPrev)
}

func (a *app) refreshSelection(cmd *cobra.Command, s *session, sel selection, dims []evidence.Dimension, age time.Duration, withPrev bool) (*session, error) {
	ctx, finishJob, err := nboot.BeginRefresh(cmd.Context(), s.r.Environment, bootstrap.App, s.r.Config.Parallel, age > 0)
	if err != nil {
		return nil, err
	}
	defer finishJob()
	app := s.r.App
	if sp := a.refresh[cmd]; sp != nil && sp.routeFamily != "" {
		app = s.r.RouteCollectionApp()
	}
	if app.Refresher == nil {
		return nil, invalid("采集需要 inventory 设备清单和设备凭据")
	}
	base, err := app.CollectionBase(ctx, withPrev)
	if err != nil {
		return nil, err
	}
	triage, _ := cmd.Flags().GetBool("triage")
	var targets []*swtele.Device
	if triage {
		_, targets, err = triagePlan(ctx, s.r, base, dims, age, sel)
	} else {
		targets, err = refreshTargets(ctx, app, base, sel)
	}
	if err != nil {
		return nil, err
	}
	events, finish := a.collectionProgress(cmd)
	res, v, err := a.refreshAndPublish(ctx, s.r, app, base, workflow.RefreshRequest{Devices: targets, Dims: dims, MaxAge: age, Inventory: true, Events: events, StrictReuse: triage})
	if errors.Is(err, workflow.ErrRefreshLimit) {
		return nil, errors.Join(invalid("查询补采超过 %d 台上限，请缩小选择范围或用 swtele collect --all 全量采集", maxRefresh), finish(""))
	}
	err = errors.Join(err, finish(res.Batch))
	if err != nil && (res.Batch != "" || res.CollectionID != "") {
		return nil, a.publishedError(err, nil, &res)
	}
	detail := a.refresh[cmd] != nil && a.refresh[cmd].versionDetails
	if err != nil && len(res.Current) == 0 && !(detail && len(res.Receipts) > 0) {
		return nil, err
	}
	if err != nil && res.Batch == "" {
		v = base.Transient(res.Current)
	}
	verbose, _ := cmd.Flags().GetBool("verbose")
	a.refreshNote(res, age > 0, verbose)
	a.readErr = err
	if len(res.Partial)+len(res.Failed) > 0 {
		a.readErr = errors.Join(a.readErr, errors.New("所选设备的采集证据不完整"))
	}
	a.freshness = &queryFreshness{Mode: "collect", Batch: res.Batch, CollectionID: res.CollectionID, ProjectionStatus: res.ProjectionStatus}
	if res.ProjectionStatus == "reused" {
		a.freshness.Batch = base.Manifest.Batch
	}
	for _, rc := range res.Receipts {
		a.freshness.Devices = append(a.freshness.Devices, cache.Freshness{Device: rc.Device, Receipt: &rc, Failure: rc.Failure})
	}
	current := res.Current
	if detail {
		current = inventoryAssets(current, a.freshness.Devices, true, false)
	}
	s.setView(v.ForDevices(current, s.r.Inventory.All()))
	s.devs = s.v.Ledger.Devices()
	return s, nil
}

func refreshTargets(ctx context.Context, app *workflow.App, base *workflow.View, sel selection) ([]*swtele.Device, error) {
	ids, err := app.Refresher.Targets(sel.flags, base.Ledger)
	if err != nil {
		return nil, err
	}
	var targets []*swtele.Device
	var selected []device.Device
	for _, id := range ids {
		d := base.Ledger.ByMgmt(id.Mgmt)
		if !d.Matches(sel.positional, id) {
			continue
		}
		if d == nil {
			d = swtele.New(id, time.Time{})
		}
		targets = append(targets, d)
		selected = append(selected, id)
	}
	if len(targets) == 0 {
		return nil, errors.New("设备清单没有匹配的采集目标")
	}
	if err := collection.ValidateTargets(ctx, selected); err != nil {
		return nil, err
	}
	return targets, nil
}
