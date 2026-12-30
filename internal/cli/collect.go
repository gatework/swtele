package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// collectOnce collects, imports and summarizes one run.
func (a *app) collectOnce(
	ctx context.Context,
	r *bootstrap.Resources,
	selectors device.Selector,
	configs string,
	events workflow.CollectionEvents,
	syncErr error,
) (cr workflow.CollectResult, ir workflow.ImportResult, err error) {
	var cfg workflow.Configs
	if dir := r.CollectionConfigDir(configs); dir != "" {
		cfg, err = bootstrap.Configs(ctx, dir)
		if err != nil {
			return workflow.CollectResult{}, workflow.ImportResult{}, err
		}
	}
	var progress func(string)
	if !a.json && !a.quiet && a.env.Stderr != nil {
		out := ncli.CheckedWriter(a.env.Stderr)
		if configs != "" && cfg == nil {
			fmt.Fprintln(out, "在线采集使用本轮设备备份，已忽略 --configs。离线配置请先用 cache import 导入，再用 ledger build --config-snapshot 叠加。")
		}
		progress = func(name string) { fmt.Fprintf(out, "准备外部观测 %s\n", term.SingleLine(name)) }
		defer func() {
			err = errors.Join(err, collectionError(ir.Manifest.Batch, "输出外部观测进度", out.Err()))
		}()
	}
	round := r.NewCollectionRound(syncErr, progress)
	app := round.Workflow(&events)
	writer := a.bindPublication(ctx, r, app, &events)
	defer func() {
		err = errors.Join(err, writer.finish(ctx, ir.Manifest.Batch, &cr))
		cr.ProjectionStatus = projectionStatus(cr.CollectionID, ir.Manifest.Batch, err)
	}()
	if replay.IsRefresh(ctx, bootstrap.App) {
		prepare := events.Prepare
		events.Prepare = func(ctx context.Context, targets []device.Device) error {
			if err := checkRefreshScope(selectors, len(targets), r.Inventory.Len()); err != nil {
				return err
			}
			return prepare(ctx, targets)
		}
	}
	cr, ir, err = app.Collect(ctx, selectors, cfg, events)
	if errors.Is(err, bootstrap.ErrNoCredentials) {
		err = term.WithIssue(invalid("缺少设备凭据：请在当前环境的 secrets/devices.env 中设置 NC_DEVICE_USERNAME 与 NC_DEVICE_PASSWORD（或按平台的 NC_<平台>_USERNAME/PASSWORD）：%w", err), term.Issue{Code: string(failure.CodeNoCreds)})
	}
	if errors.Is(err, workflow.ErrNoCollector) {
		err = fmt.Errorf("未配置在线采集：请在当前环境的 config/swtele.yml 中设置 inventory（设备清单），并在当前环境的 secrets/devices.env 中提供 NC_DEVICE_USERNAME/NC_DEVICE_PASSWORD：%w", err)
	}
	if ir.Manifest.Batch == "" {
		ir.Manifest.CollectionSources = round.Sources()
	}
	return cr, ir, err
}

// A failure after publication must not imply that collecting again is safe.
func collectionError(batch, action string, cause error) error {
	if cause == nil {
		return nil
	}
	err := fmt.Errorf("%s：%w", action, cause)
	if batch != "" {
		return &workflow.BatchCommittedError{Batch: batch, Err: err}
	}
	return err
}

// Keep the committed batch and error chain available to callers. Producer
// and archive errors can contain private text and must stay out of diagnostics.
type publishedCollectionError struct {
	batch string
	cause error
}

func (e *publishedCollectionError) Error() string {
	return fmt.Sprintf("批次 %s 已发布，后续处理失败：%v", term.SingleLine(e.batch), failure.Classify(e.cause))
}

func (e *publishedCollectionError) Unwrap() error { return e.cause }

func collectionDiagnostic(cause error) error {
	if committed, ok := errors.AsType[*workflow.BatchCommittedError](cause); ok {
		return &publishedCollectionError{batch: committed.Batch, cause: cause}
	}
	return cause
}

func (a *app) collectionProgress(cmd *cobra.Command) (workflow.CollectionEvents, func(string) error) {
	if a.quiet || a.json {
		return workflow.CollectionEvents{}, func(string) error { return nil }
	}
	progress := term.NewBatchProgress(cmd.Context(), cmd.ErrOrStderr(), a.env.Environ["TERM"] == "dumb")
	events := workflow.CollectionEvents{
		Targets:  func(n int) { progress.Begin("采集设备回显", n) },
		Started:  progress.Start,
		Finished: progress.Finish,
	}
	return events, func(batch string) error {
		progress.Close()
		return collectionError(batch, "输出采集进度", progress.Err())
	}
}

// Check the actual expansion against the publication parent before any
// producer or device is contacted. Fleet operations belong to the operator.
func checkRefreshScope(selection device.Selector, targets, inventory int) error {
	if selection.Empty() || targets < 1 || targets > maxRefresh || (inventory > 1 && targets >= inventory) {
		return ncli.WithIssue(ncli.ErrUsage, "select", "refresh_scope")
	}
	return nil
}

// Announce the resolved device limit once. The progress line counts workers
// from dispatch through snapshot persistence, including local waits.
func (a *app) foregroundLimits(cmd *cobra.Command, workers int) error {
	ctx, err := a.env.CollectionLimits(cmd.Context(), workers)
	if err != nil {
		return err
	}
	cmd.SetContext(ctx)
	if a.quiet || a.json {
		return nil
	}
	out := ncli.CheckedWriter(cmd.ErrOrStderr())
	fmt.Fprintf(out, "本机采集并发上限 %d 台。进行中含排队、执行命令和写缓存，整台处理结束后计入完成数。\n", workers)
	return out.Err()
}

func (a *app) collectCmd() *cobra.Command {
	var configs string
	var maxAge time.Duration
	var dryRun, nativeOnly bool
	cmd := &cobra.Command{
		Use: "collect [选择器...]", Aliases: []string{"采集"}, Short: shortCollect,
		Example: "  swtele collect --all           # 按各平台的默认命令采集清单中的设备\n  swtele collect site=hq role=access",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := ncli.ValidateCollection(true, maxAge); err != nil {
				return err
			}
			scoped := replay.IsRefresh(cmd.Context(), bootstrap.App)
			if scoped && (!nativeOnly || maxAge != 0 || dryRun || cmd.Flags().Changed("all")) {
				return operator.ErrDenied
			}
			sel, err := collectionSelection(cmd, args, dryRun)
			if err != nil {
				return err
			}
			kind, dims, err := collectionScope(cmd, configs, maxAge)
			if err != nil {
				return err
			}
			r, err := a.openResources(cmd.Context(), bootstrap.Settings{Query: true, ReadOnly: dryRun, NativeOnly: nativeOnly, Kind: kind})
			if err != nil {
				return err
			}
			auto := !scoped && !cmd.Flags().Changed("max-age") && configs == "" && operator.DeviceAuthorization(cmd.Context()) == nil
			if auto {
				maxAge = automaticCollectionAge(r.Environment, kind, len(dims) > 0)
			}
			if !dryRun {
				finish, err := a.beginCollection(cmd, r, scoped, maxAge > 0 || auto && r.Environment.AutomaticAge(true, false) > 0)
				if err != nil {
					return err
				}
				defer finish()
			}
			if len(dims) > 0 {
				return a.collectDimensions(cmd, r, sel, dims, maxAge, dryRun, scoped)
			}
			return a.collectDefault(cmd, r, sel, configs, maxAge, dryRun, scoped)
		},
	}
	ncli.KindFlag(cmd)
	cmd.Flags().Bool("all", false, "明确选择清单中的所有设备，仍可用 --exclude 排除设备")
	cmd.Flags().StringArray("dimension", nil, "只采集指定运行维度及依赖，可重复，例如 cpu、memory、optics")
	setDimensionChoices(cmd)
	cmd.Flags().BoolVar(&nativeOnly, "native-only", false, "只采集本模块设备，跳过 Fabric 和 Wireless 外部来源")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "预览设备、配置命令及外部来源范围")
	ncli.SetPreviewSchema(cmd, "swtele.collect.preview.v1")
	ncli.CollectionFlags(cmd.Flags(), nil, &maxAge)
	cmd.Flags().StringVar(&configs, "configs", "", flagConfigs)
	return cmd
}

func collectionScope(cmd *cobra.Command, configs string, maxAge time.Duration) (string, []evidence.Dimension, error) {
	kind, err := ncli.CollectionKind(cmd)
	if err != nil {
		return "", nil, err
	}
	if (kind == "running-config" || kind == "runtime") && (configs != "" || maxAge > 0) {
		return "", nil, invalid("指定采集范围时不能混入外部配置或复用其他范围的快照")
	}
	dims, err := requestedDimensions(cmd)
	if err != nil {
		return "", nil, err
	}
	if len(dims) > 0 {
		if configs != "" {
			return "", nil, invalid("--dimension 只采集运行态，不能同时指定 --configs")
		}
		kind = "runtime"
	}
	return kind, dims, nil
}

func (a *app) beginCollection(cmd *cobra.Command, r *bootstrap.Resources, scoped, automatic bool) (func(), error) {
	ctx, finish, err := nboot.BeginRefresh(cmd.Context(), r.Environment, "swtele", r.Config.Parallel, automatic)
	if err != nil {
		return nil, err
	}
	cmd.SetContext(ctx)
	if a.env.CollectionLimits != nil && !scoped {
		if err = a.foregroundLimits(cmd, r.Config.Parallel); err != nil {
			finish()
			return nil, err
		}
	}
	return finish, nil
}

func (a *app) collectDefault(cmd *cobra.Command, r *bootstrap.Resources, sel selection, configs string, maxAge time.Duration, dryRun, scoped bool) error {
	var syncErr, err error
	if !dryRun && r.Config.Netdisco != nil && !scoped {
		syncErr, err = r.PrepareInventory(cmd.Context(), a.env.Now(), true)
		if err != nil {
			return err
		}
	}
	if dryRun {
		plan, err := r.PlanCollection(cmd.Context(), sel.positional, sel.flags)
		if err != nil {
			return err
		}
		return a.describeCollection(r, plan)
	}
	selectors, err := r.CollectionSelector(cmd.Context(), sel.positional, sel.flags)
	if err != nil {
		return err
	}
	if maxAge > 0 && operator.DeviceAuthorization(cmd.Context()) == nil && configs == "" && r.CanReuseNativeCollection() {
		done, err := a.useRecentCollection(cmd, r, selectors, maxAge)
		if done || err != nil {
			return err
		}
	}
	return a.runCollection(cmd, r, selectors, configs, syncErr)
}

func (a *app) runCollection(cmd *cobra.Command, r *bootstrap.Resources, selectors device.Selector, configs string, syncErr error) error {
	events, finish := a.collectionProgress(cmd)
	cr, ir, err := a.collectOnce(cmd.Context(), r, selectors, configs, events, syncErr)
	if err != nil && ir.Manifest.Batch == "" && len(cr.Receipts) == 0 && errors.Is(err, ncli.ErrUsage) {
		return errors.Join(err, finish(""))
	}
	return errors.Join(collectionDiagnostic(err), finish(ir.Manifest.Batch), a.writeCollection(cmd.Context(), cr, ir, r))
}

func (a *app) useRecentCollection(cmd *cobra.Command, r *bootstrap.Resources, sel device.Selector, age time.Duration) (bool, error) {
	batch, err := r.ReusableCollection(cmd.Context(), sel, age, a.env.Now())
	if err != nil || batch == "" {
		return false, err
	}
	v, err := r.App.OpenSelected(cmd.Context(), batch, true, ledger.Selection{Selectors: []device.Selector{sel}})
	if err != nil {
		return false, err
	}
	summary := a.collectionReadiness(v, r, sel)
	sources := selectedSources(v.Manifest.CollectionSources, observedMembers(v.Ledger, v.Manifest, sel), sel)
	if a.json {
		return true, a.writeQuery(map[string]any{"kind": r.CollectionKind(), "path": r.Data, "batch": batch, "ledger_batch": batch, "collection_id": v.Manifest.CollectionID, "projection_status": "reused", "reused": true, "readiness": summary, "sources": sources})
	}
	if !a.quiet {
		fmt.Fprintf(a.out(), "复用批次 %s\n", term.SingleLine(batch))
		writeSources(a.out(), sources)
		writeReadiness(a.out(), summary)
	}
	_, err = fmt.Fprintln(a.out(), term.SingleLine(r.Data))
	return true, err
}

func (a *app) writeCollection(ctx context.Context, cr workflow.CollectResult, ir workflow.ImportResult, r *bootstrap.Resources) error {
	summary := a.collectionReadiness(cr.View, r, device.Selector{})
	if a.json {
		policy, err := r.Environment.ResolveCollection("swtele", a.parallel)
		if err != nil {
			return err
		}
		policy.Limit(r.Config.Parallel, "caller")
		policy.Limit(cr.Devices, "targets")
		policy.Observe(ctx)
		complete := max(0, cr.Collected-len(cr.Partial))
		counts := map[string]int{"selected": cr.Devices, "complete": complete, "partial": len(cr.Partial), "failed": len(cr.Failed), "unsupported": len(cr.Unsupported)}
		if writeErr := a.invocation.WriteResult(map[string]any{"kind": r.CollectionKind(), "counts": counts, "concurrency": policy, "collection_id": cr.CollectionID, "ledger_batch": ir.Manifest.Batch, "projection_status": cr.ProjectionStatus, "collect": cr, "import": ir, "readiness": summary, "sources": ir.Manifest.CollectionSources}, nil); writeErr != nil {
			return writeErr
		}
	} else if cr.Devices > 0 {
		if len(cr.Partial) == 0 {
			fmt.Fprintf(a.out(), "采集 %d 台，成功 %d 台，失败 %d 台\n", cr.Devices, cr.Collected, len(cr.Failed))
		} else {
			fmt.Fprintf(a.out(), "采集 %d 台，取得数据 %d 台，失败 %d 台，证据不完整 %d 台\n",
				cr.Devices, cr.Collected, len(cr.Failed), len(cr.Partial))
		}
		for _, h := range cr.Failed {
			fmt.Fprintf(a.out(), "  失败：%s\n", h)
		}
		if ir.Manifest.Batch != "" {
			fmt.Fprintf(a.out(), "批次 %s：解析 %d 台，配置备份 %d 台，配置意图解析 %d 台，终端 %d 个，迁移 %d 个\n", ir.Manifest.Batch, ir.Decoded, cr.BackedUp, ir.Configured, ir.Endpoints, len(ir.Moves))
			writeReadiness(a.out(), summary)
			writeSources(a.out(), ir.Manifest.CollectionSources)
		}
	}
	return errors.Join(partialCollection(cr), sourceGaps(ir.Manifest.CollectionSources))
}

func (a *app) describeCollection(r *bootstrap.Resources, plan bootstrap.CollectionPlan) error {
	if r.Environment != nil && r.Environment.Paths.Dir != "" {
		policy, err := r.Environment.ResolveCollection("swtele", a.parallel)
		if err != nil {
			return err
		}
		policy.Limit(r.Config.Parallel, "caller")
		policy.Limit(len(plan.Devices), "targets")
		plan.Concurrency = &policy
	}
	plan.Kind = r.CollectionKind()
	return a.showCollectionPlan(plan)
}

func (a *app) showCollectionPlan(p bootstrap.CollectionPlan) error {
	if len(p.Devices) == 0 {
		p.EmptyReason = "no_match"
		if p.InventorySize == 0 {
			p.EmptyReason = "inventory_empty"
		}
		if slices.ContainsFunc(p.Sources, func(src ledger.CollectionSource) bool { return src.Reason == "inventory_sync" }) {
			p.EmptyReason = "inventory_pending"
		}
		if !a.json {
			if p.EmptyReason == "inventory_pending" {
				fmt.Fprintln(a.out(), "清单正在等待同步。预览未同步清单或连接设备。")
			} else if p.InventorySize == 0 {
				fmt.Fprintln(a.out(), "当前环境的设备清单为空，请先核对环境和清单。预览未连接设备。")
			} else {
				fmt.Fprintf(a.out(), "清单有 %d 台设备，当前条件未匹配设备。预览未连接设备。\n", p.InventorySize)
			}
		}
	}
	if a.json {
		if err := a.writeQuery(p); err != nil {
			return err
		}
	} else {
		for _, d := range p.Devices {
			fmt.Fprintf(a.out(), "%s (%s)  %s\n", term.SingleLine(d.Device.Label()), term.SingleLine(d.Device.Platform), d.Status)
			for _, cmd := range slices.Concat(d.Commands, d.ConfigCommands) {
				fmt.Fprintln(a.out(), "  "+term.SingleLine(cmd))
			}
			for _, cmd := range d.Conditional {
				fmt.Fprintln(a.out(), "  按本轮设备状态执行  "+term.SingleLine(cmd))
			}
			for _, cmd := range d.PreviouslyApplicable {
				fmt.Fprintln(a.out(), "  上一批次适用  "+term.SingleLine(cmd))
			}
		}
		writeSources(a.out(), p.Sources)
	}
	return sourceGaps(p.Sources)
}

func sourceGaps(sources []ledger.CollectionSource) error {
	var gaps []string
	for _, src := range sources {
		if src.Status == "partial" || src.Status == "failed" {
			gaps = append(gaps, term.SingleLine(src.Name)+" ("+src.Reason+")")
		}
	}
	if len(gaps) == 0 {
		return nil
	}
	return fmt.Errorf("采集来源存在缺口：%s", strings.Join(gaps, "、"))
}

func writeSources(w io.Writer, sources []ledger.CollectionSource) {
	for _, src := range sources {
		fmt.Fprintf(w, "%s  %s  %d 台  %s\n", term.SingleLine(src.Name), src.Status, len(src.Hosts), src.Reason)
	}
}

func partialCollection(cr workflow.CollectResult) error {
	var gaps error
	if len(cr.Partial) > 0 {
		gaps = fmt.Errorf("采集证据不完整：%d/%d 台设备", len(cr.Partial), cr.Devices)
	}
	if len(cr.Failed) != 0 {
		gaps = errors.Join(gaps, fmt.Errorf("采集失败：%d/%d 台设备", len(cr.Failed), cr.Devices))
	}
	return gaps
}

// Exclusions alone never imply permission to dial an entire inventory.
func collectionSelection(cmd *cobra.Command, args []string, preview bool) (selection, error) {
	if _, err := device.ParseSelection(args, nil); err != nil {
		return selection{}, invalid("无效的设备选择器：%w", err)
	}
	s, err := selectDevices(cmd, args)
	if err != nil {
		return selection{}, err
	}
	all, _ := cmd.Flags().GetBool("all")
	hasTarget := s.positive(cmd)
	if all && hasTarget {
		return selection{}, invalid("--all 与设备选择器不能同时使用")
	}
	if !preview && !hasTarget && !all {
		return selection{}, invalid("请指定设备选择器，或用 --all 确认全量采集")
	}
	return s, nil
}

// collectDimensions always uses the native runtime probes. Configuration
// procedures, inventory synchronization and cross-module producers stay out.
func (a *app) collectDimensions(cmd *cobra.Command, r *bootstrap.Resources, sel selection, dims []evidence.Dimension, age time.Duration, dry, scoped bool) error {
	ctx := cmd.Context()
	base, err := r.App.CollectionBase(ctx, false)
	if err != nil {
		return err
	}
	plan, targets, err := r.DimensionPlan(ctx, base, dims, age, sel.positional, sel.flags)
	if dry && (errors.Is(err, bootstrap.ErrNoTargets) || errors.Is(err, workflow.ErrNoCollector) && r.Inventory != nil && r.Inventory.Len() == 0) && ctx.Err() == nil {
		return a.describeCollection(r, plan)
	}
	if err != nil {
		return err
	}
	if dry {
		return a.describeCollection(r, plan)
	}
	if scoped {
		if err := checkRefreshScope(sel.flags, len(targets), r.Inventory.Len()); err != nil {
			return err
		}
	}
	events, finish := a.collectionProgress(cmd)
	res, v, err := a.refreshAndPublish(ctx, r, r.App, base, workflow.RefreshRequest{Fleet: !scoped, ExplicitDimensions: true, Devices: targets, Dims: dims, MaxAge: age, Inventory: true, Events: events})
	if res.ProjectionStatus == "reused" {
		err = errors.Join(err, partialCollection(dimensionResult(len(targets), res, v)))
		if a.json {
			return errors.Join(err, finish(""), a.writeQuery(map[string]any{"kind": r.CollectionKind(), "reused": true, "dimensions": dims, "collection_id": res.CollectionID, "ledger_batch": base.Manifest.Batch, "projection_status": "reused", "receipts": res.Receipts}))
		}
		a.refreshNote(res, true, false)
		return errors.Join(err, finish(""))
	}
	cr := dimensionResult(len(targets), res, v)
	return errors.Join(collectionDiagnostic(err), finish(res.Batch), a.writeCollection(ctx, cr, res.Import, r))
}

func dimensionResult(total int, res workflow.RefreshResult, v *workflow.View) workflow.CollectResult {
	cr := workflow.CollectResult{Devices: total, Collected: len(res.Refreshed), Failed: res.Failed, Partial: res.Partial, Receipts: res.Receipts, CollectionID: res.CollectionID, ProjectionStatus: res.ProjectionStatus}
	if res.Batch != "" {
		cr.View = v
	}
	return cr
}

func (a *app) refreshAndPublish(ctx context.Context, r *bootstrap.Resources, app *workflow.App, base *workflow.View, req workflow.RefreshRequest) (workflow.RefreshResult, *workflow.View, error) {
	req.MaxAge = r.ReuseAge(req.MaxAge, false)
	local := *app
	writer := a.bindPublication(ctx, r, &local, &req.Events)
	res, next, err := local.Refresh(ctx, base, req)
	if err == nil && res.Batch == "" && len(res.Fresh) == len(req.Devices) {
		res.CollectionID = reusedCollection(base.Manifest, res.Receipts)
		res.ProjectionStatus = "reused"
		return res, next, writer.spool.Close()
	}
	run := workflow.CollectResult{Receipts: res.Receipts}
	err = errors.Join(err, writer.finish(ctx, res.Batch, &run))
	res.CollectionID = run.CollectionID
	res.ProjectionStatus = projectionStatus(run.CollectionID, res.Batch, err)
	return res, next, err
}

func requestedDimensions(cmd *cobra.Command) ([]evidence.Dimension, error) {
	values, err := cmd.Flags().GetStringArray("dimension")
	if err != nil || len(values) == 0 {
		return nil, err
	}
	dims := make([]evidence.Dimension, len(values))
	for i, d := range values {
		dims[i] = evidence.Dimension(d)
	}
	out, err := collection.ResolveDimensions(bootstrap.Capabilities(), dims)
	if err != nil {
		return nil, invalid("设备运行维度无效：%w", err)
	}
	return out, nil
}

func setDimensionChoices(cmd *cobra.Command) {
	var dims []string
	for _, capability := range bootstrap.Capabilities() {
		dims = append(dims, string(capability.ID))
	}
	ncli.SetChoices(cmd.Flags().Lookup("dimension"), dims...)
}

// A whole-batch reuse needs every native dimension. Scoped kind-only
// collection cannot reuse an unrelated snapshot with a wider scope.
func automaticCollectionAge(env *nboot.Environment, kind string, dimensions bool) time.Duration {
	if dimensions {
		return env.AutomaticAge(true, false)
	}
	if kind == "both" || kind == "" {
		if age := env.AutomaticAge(true, true); age > 0 {
			return min(age, env.FastAge())
		}
	}
	return 0
}
