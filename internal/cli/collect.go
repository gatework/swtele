package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// configs opens the backup directory of the flag, else of the
// configuration; ok is false when neither names one.
func (a *app) configs(ctx context.Context, r *bootstrap.Resources, flag string) (cfg workflow.Configs, ok bool, err error) {
	dir := cmp.Or(flag, r.ConfigsDir)
	if dir == "" {
		return nil, false, nil
	}
	c, err := bootstrap.Configs(ctx, dir)
	if err != nil {
		return nil, false, err
	}
	return c, true, nil
}

// collectOnce collects, imports and summarizes one run.
func (a *app) collectOnce(
	ctx context.Context,
	r *bootstrap.Resources,
	selectors device.Selector,
	configs string,
	events workflow.CollectionEvents,
	syncErr error,
) (cr workflow.CollectResult, ir workflow.ImportResult, err error) {
	cfg, _, err := a.configs(ctx, r, configs)
	if err != nil {
		return workflow.CollectResult{}, workflow.ImportResult{}, err
	}
	var progress func(string)
	if !a.json && !a.quiet && a.env.Stderr != nil {
		out := ncli.CheckedWriter(a.env.Stderr)
		progress = func(name string) { fmt.Fprintf(out, "准备外部观测 %s\n", term.SingleLine(name)) }
		defer func() {
			err = errors.Join(err, collectionError(ir.Manifest.Batch, "输出外部观测进度", out.Err()))
		}()
	}
	layout := nboot.Env{App: "swtele", Home: a.env.Home, Environ: a.env.Environ}
	collection := environment.NewCollection("swtele", a.env.Now())
	spool := environment.NewCaptureSpool(layout.TempDir(layout.EnvironmentName(r.Environment)))
	if layout.DatabaseTarget(layout.EnvironmentName(r.Environment)) != "" {
		events.Observe = func(c capture.Capture) error { return spool.Put(ctx, c) }
	}
	defer func() {
		err = errors.Join(err, collectionError(ir.Manifest.Batch, "清理临时采集文件", spool.Close()))
	}()
	round := r.NewCollectionRound(syncErr, progress)
	app := round.Workflow(&events)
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
	if len(cr.Receipts) > 0 && events.Observe != nil {
		collection.Finished = a.env.Now()
		persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if storeErr := publishCollection(persist, layout.DatabaseTarget(layout.EnvironmentName(r.Environment)), layout.EnvironmentName(r.Environment), collection, &spool, &cr); storeErr != nil {
			err = errors.Join(err, collectionError(ir.Manifest.Batch, "保存采集记录", storeErr))
		} else {
			cr.CollectionID = collection.ID
		}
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

func (a *app) collectCmd() *cobra.Command {
	var configs string
	var maxAge time.Duration
	var dryRun, nativeOnly bool
	cmd := &cobra.Command{
		Use: "collect [选择器...]", Aliases: []string{"采集"}, Short: shortCollect,
		Example: "  swtele collect                 # 按各平台的默认命令采集清单中的设备\n  swtele collect site=hq role=access",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := ncli.ValidateCollection(true, maxAge); err != nil {
				return err
			}
			scoped := replay.IsRefresh(cmd.Context(), bootstrap.App)
			if scoped && (!nativeOnly || maxAge != 0 || dryRun) {
				return operator.ErrDenied
			}
			sel, err := selectDevices(cmd, args)
			if err != nil {
				return err
			}
			r, err := a.openResources(cmd.Context(), bootstrap.Settings{Query: true, ReadOnly: dryRun, NativeOnly: nativeOnly})
			if err != nil {
				return err
			}
			var syncErr error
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
				return a.showCollectionPlan(plan)
			}
			selectors, err := r.CollectionSelector(cmd.Context(), sel.positional, sel.flags)
			if err != nil {
				return err
			}
			if maxAge > 0 && operator.DeviceAuthorization(cmd.Context()) == nil && configs == "" && r.ConfigsDir == "" && r.CanReuseNativeCollection() {
				done, err := a.useRecentCollection(cmd, r, selectors, maxAge)
				if done || err != nil {
					return err
				}
			}
			return a.runCollection(cmd, r, selectors, configs, syncErr)
		},
	}
	cmd.Flags().BoolVar(&nativeOnly, "native-only", false, "只采集本模块设备，跳过 Fabric 和 Wireless 外部来源")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "预览设备、配置命令及外部来源范围")
	ncli.CollectionFlags(cmd.Flags(), nil, &maxAge)
	cmd.Flags().StringVar(&configs, "configs", "", flagConfigs)
	return cmd
}

func (a *app) runCollection(cmd *cobra.Command, r *bootstrap.Resources, selectors device.Selector, configs string, syncErr error) error {
	events, finish := a.collectionProgress(cmd)
	cr, ir, err := a.collectOnce(cmd.Context(), r, selectors, configs, events, syncErr)
	if err != nil && ir.Manifest.Batch == "" && len(cr.Receipts) == 0 && errors.Is(err, ncli.ErrUsage) {
		return errors.Join(err, finish(""))
	}
	return errors.Join(collectionDiagnostic(err), finish(ir.Manifest.Batch), a.writeCollection(cr, ir, r))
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
		return true, a.writeQuery(map[string]any{"path": r.Data, "batch": batch, "reused": true, "readiness": summary, "sources": sources})
	}
	if !a.quiet {
		fmt.Fprintf(a.out(), "复用批次 %s\n", term.SingleLine(batch))
		writeSources(a.out(), sources)
		writeReadiness(a.out(), summary)
	}
	_, err = fmt.Fprintln(a.out(), term.SingleLine(r.Data))
	return true, err
}

func (a *app) writeCollection(cr workflow.CollectResult, ir workflow.ImportResult, r *bootstrap.Resources) error {
	summary := a.collectionReadiness(cr.View, r, device.Selector{})
	if a.json {
		if writeErr := a.invocation.WriteResult(map[string]any{"collect": cr, "import": ir, "readiness": summary, "sources": ir.Manifest.CollectionSources}, nil); writeErr != nil {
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

func (a *app) showCollectionPlan(p bootstrap.CollectionPlan) error {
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
