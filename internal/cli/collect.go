package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/event"
	"github.com/gatework/netops/job"
	"github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/store/runs"
	"github.com/gatework/netops/term"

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
func (a *app) collectOnce(ctx context.Context, r *bootstrap.Resources, selectors device.Selector, configs string, events workflow.CollectionEvents, syncErr error) (workflow.CollectResult, workflow.ImportResult, error) {
	cfg, _, err := a.configs(ctx, r, configs)
	if err != nil {
		return workflow.CollectResult{}, workflow.ImportResult{}, err
	}
	var progress func(string)
	if !a.json && !a.quiet && a.env.Stderr != nil {
		progress = func(name string) { fmt.Fprintf(a.env.Stderr, "准备外部观测 %s\n", term.SingleLine(name)) }
	}
	layout := nboot.Env{App: "swtele", Home: a.env.Home, Environ: a.env.Environ}
	collection := environment.NewCollection("swtele", a.env.Now())
	var spool environment.CaptureSpool
	if layout.DataRoot() != "" {
		events.Observe = func(c capture.Capture) error { return spool.Put(ctx, c) }
	}
	defer spool.Close()
	round := r.NewCollectionRound(syncErr, progress)
	app := round.Workflow(&events)
	cr, ir, err := app.Collect(ctx, selectors, cfg, events)
	if len(cr.Receipts) > 0 && events.Observe != nil {
		collection.Finished = a.env.Now()
		persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if storeErr := publishCollection(persist, layout.DataRoot(), layout.EnvironmentName(r.Environment), collection, &spool, &cr); storeErr != nil {
			err = errors.Join(err, storeErr)
		} else {
			cr.CollectionID = collection.ID
		}
	}
	if ir.Manifest.Batch == "" {
		ir.Manifest.CollectionSources = round.Sources()
	}
	if errors.Is(err, bootstrap.ErrNoCredentials) {
		return cr, ir, invalid("缺少设备凭据：请在 ~/.gatework/.env 中设置 NC_DEVICE_USERNAME 与 NC_DEVICE_PASSWORD（或按平台的 NC_<平台>_USERNAME/PASSWORD）")
	}
	if errors.Is(err, workflow.ErrNoCollector) {
		return cr, ir, errors.New("未配置在线采集：请在 ~/.gatework/swtele.yml 中设置 inventory（设备清单），并在 ~/.gatework/.env 中提供 NC_DEVICE_USERNAME/NC_DEVICE_PASSWORD")
	}
	return cr, ir, err
}

func (a *app) collectionProgress(cmd *cobra.Command) (workflow.CollectionEvents, func()) {
	if a.quiet || a.json {
		return workflow.CollectionEvents{}, func() {}
	}
	progress := term.NewBatchProgress(cmd.Context(), cmd.ErrOrStderr(), a.env.Environ["TERM"] == "dumb")
	return workflow.CollectionEvents{
		Targets:  func(n int) { progress.Begin("采集设备回显", n) },
		Started:  progress.Start,
		Finished: progress.Finish,
	}, progress.Close
}

func (a *app) collectCmd() *cobra.Command {
	var configs string
	var maxAge time.Duration
	var dryRun bool
	cmd := &cobra.Command{
		Use: "collect [选择器...]", Aliases: []string{"采集"}, Short: shortCollect,
		Example: "  swtele collect                 # 按各平台的默认命令采集清单中的设备\n  swtele collect site=hq role=access",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := ncli.ValidateCollection(true, maxAge); err != nil {
				return err
			}
			if _, err := selectDevices(cmd, args); err != nil {
				return err
			}
			r, err := a.openResources(cmd.Context(), bootstrap.Settings{Query: true, ReadOnly: dryRun})
			if err != nil {
				return err
			}
			var syncErr error
			if !dryRun && r.Config.Netdisco != nil {
				syncErr, err = r.PrepareInventory(cmd.Context(), a.env.Now(), true)
				if err != nil {
					return err
				}
			}
			selectors, err := collectionSelectors(cmd, args, r.Inventory)
			if err != nil {
				return err
			}
			if dryRun {
				plan, err := r.PlanCollection(cmd.Context(), selectors)
				if err != nil {
					return err
				}
				return a.showCollectionPlan(plan)
			}
			if maxAge > 0 && configs == "" && r.ConfigsDir == "" && r.CanReuseNativeCollection() {
				done, err := a.useRecentCollection(cmd, r, selectors, maxAge)
				if done || err != nil {
					return err
				}
			}
			events, finish := a.collectionProgress(cmd)
			cr, ir, err := a.collectOnce(cmd.Context(), r, selectors, configs, events, syncErr)
			finish()
			return errors.Join(err, a.writeCollection(cr, ir, r))
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "预览设备、配置命令及外部来源范围")
	ncli.CollectionFlags(cmd.Flags(), nil, &maxAge)
	cmd.Flags().StringVar(&configs, "configs", "", flagConfigs)
	return cmd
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
		fmt.Fprintf(a.out(), "采集 %d 台，成功 %d 台，失败 %d 台\n", cr.Devices, cr.Collected, len(cr.Failed))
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
	if len(cr.Partial) > 0 {
		return fmt.Errorf("采集证据不完整：%d/%d 台设备", len(cr.Partial), cr.Devices)
	}
	if len(cr.Failed) != 0 {
		return fmt.Errorf("采集失败：%d/%d 台设备", len(cr.Failed), cr.Devices)
	}
	return nil
}

func (a *app) watchCmd() *cobra.Command {
	var every string
	var once bool
	var rounds int
	cmd := &cobra.Command{
		Use: "watch [选择器...]", Aliases: []string{"巡检"}, Short: shortWatch,
		Example: "  swtele watch --every @every 4h\n  swtele watch --every '0 */2 * * *' role=core",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runWatch(cmd, args, every, once, rounds)
		},
	}
	cmd.Flags().StringVar(&every, "every", "", flagEvery)
	cmd.Flags().BoolVar(&once, "once", false, flagOnce)
	cmd.Flags().IntVar(&rounds, "rounds", 0, "立即采集一轮，按计划继续到指定轮数后退出")
	cmd.MarkFlagsMutuallyExclusive("rounds", "once")
	return cmd
}

func (a *app) runWatch(cmd *cobra.Command, args []string, every string, once bool, rounds int) error {
	if cmd.Flags().Changed("rounds") && rounds < 1 {
		return invalid("--rounds 必须为正整数")
	}
	r, err := a.load(cmd.Context())
	if err != nil {
		return err
	}
	if a.offline {
		return invalid("watch 需要在线采集，与 --offline 冲突")
	}
	if _, err := selectDevices(cmd, args); err != nil {
		return err
	}
	expr := cmp.Or(every, r.Config.Schedule, "@every 4h")
	spec, err := job.ParseSpec(expr, time.Local)
	if err != nil {
		return invalid("无效的计划 %q：%w", expr, err)
	}
	if rounds > 1 && spec.Next(a.env.Now()).IsZero() {
		return invalid("计划中没有下一次巡检时间")
	}
	bus, err := a.bus(r)
	if err != nil {
		return err
	}
	hist, err := runs.Open(filepath.Join(r.Data, "runs"), 200)
	if err != nil {
		return err
	}
	var cause error
	j := job.Job{Name: "swtele.watch", Spec: spec, Timeout: 6 * time.Hour,
		Run: func(ctx context.Context) (string, error) {
			summary, err := a.scheduledCollection(ctx, r, cmd, args, bus)
			if once || rounds > 0 {
				cause = err
			} else {
				logWatch(cmd.ErrOrStderr(), summary, err)
			}
			return summary, err
		}}
	s, err := job.NewScheduler([]job.Job{j}, job.Options{History: hist, Events: bus, Source: "swtele"})
	if err != nil {
		return err
	}
	if rounds > 0 {
		return a.watchRounds(cmd.Context(), rounds, j, s)
	}
	if once {
		run := s.RunNow(cmd.Context(), j)
		return a.writeWatchResult(run, cause)
	}
	out := a.out()
	if a.json {
		out = cmd.ErrOrStderr()
	}
	fmt.Fprintf(out, "按计划 %s 定时采集与评估，Ctrl-C 结束\n", spec)
	err = s.Run(cmd.Context())
	if a.json && errors.Is(err, context.Canceled) {
		if writeErr := a.invocation.WriteResult(map[string]any{"job": j.Name, "status": job.StatusCancelled}, nil); writeErr != nil {
			return writeErr
		}
	}
	return err
}

// writeWatchResult reports a single run and maps its status to the command result.
func (a *app) writeWatchResult(run job.Run, cause error) error {
	var err error
	if a.json {
		var reason string
		if cause != nil {
			reason = term.SingleLine(cause.Error())
		}
		err = a.invocation.WriteResult(struct {
			job.Run
			Reason string `json:"reason,omitempty"`
		}{run, reason}, nil)
	} else {
		_, err = fmt.Fprintf(a.out(), "%s：%s %v\n", run.Status, run.Summary, run.Codes)
	}
	if err != nil {
		return err
	}
	switch run.Status {
	case job.StatusSucceeded:
		return nil
	case job.StatusCancelled:
		return context.Canceled
	case job.StatusFailed:
		if cause != nil {
			return cause
		}
		return fmt.Errorf("巡检失败：%v", run.Codes)
	default:
		return fmt.Errorf("未知巡检状态：%q", run.Status)
	}
}

// bus publishes events to the configured routes (events file, webhook).
func (a *app) bus(r *bootstrap.Resources) (*event.Bus, error) {
	return event.NewBus(r.Routes...)
}

// watchRun is one scheduled run: collect, import, assess, and publish the
// high findings and endpoint moves.
func (a *app) watchRun(ctx context.Context, r *bootstrap.Resources, bus *event.Bus, selectors device.Selector, syncErr error) (string, error) {
	cr, ir, err := a.collectOnce(ctx, r, selectors, "", workflow.CollectionEvents{}, syncErr)
	if err != nil {
		if ir.Manifest.Batch != "" {
			return "已发布批次 " + ir.Manifest.Batch, err
		}
		return "", err
	}
	s := &session{v: cr.View, r: r}
	for _, d := range cr.View.Ledger.Devices() {
		if _, renewed := slices.BinarySearch(ir.Manifest.Refreshed.Hosts, d.Identity.Mgmt.String()); renewed {
			s.devs = append(s.devs, d)
		}
	}
	res, err := s.assess(ctx)
	if err != nil {
		return "", err
	}
	now := a.env.Now()
	var events []event.Event
	high := 0
	for _, f := range filter(res, assess.SeverityHigh, "") {
		high++
		e, err := event.New(event.Event{Kind: event.KindComplianceViolation, Severity: f.Severity, At: now, Source: "swtele",
			Device: findingField(f, "mgmt"), Subject: f.Subject.String(), Summary: string(f.Rule) + "：" + f.Title, Fields: f.Fields})
		if err == nil {
			events = append(events, e)
		}
	}
	for _, m := range ir.Moves {
		e, err := event.New(event.Event{Kind: "endpoint.moved", Severity: assess.SeverityInfo, At: now, Source: "swtele",
			Subject: m.IP + " " + m.MAC, Summary: "终端迁移：" + m.From.Device + " " + m.From.Port + " → " + m.To.Device + " " + m.To.Port})
		if err == nil {
			events = append(events, e)
		}
	}
	if err := bus.Publish(ctx, events...); err != nil {
		return "", err
	}
	summary := fmt.Sprintf("采集 %d/%d 台，批次 %s，高危发现 %d，终端迁移 %d", cr.Collected, cr.Devices, ir.Manifest.Batch, high, len(ir.Moves))
	if err := errors.Join(partialCollection(cr), sourceGaps(ir.Manifest.CollectionSources)); err != nil {
		return fmt.Sprintf("%s，失败 %d 台，部分 %d 台", summary, len(cr.Failed), len(cr.Partial)), err
	}
	return summary, nil
}

func (a *app) scheduledCollection(ctx context.Context, r *bootstrap.Resources, cmd *cobra.Command, args []string, bus *event.Bus) (string, error) {
	warning, err := r.PrepareWatch(ctx, a.env.Now())
	if err != nil {
		return "", err
	}
	if warning != nil {
		fmt.Fprintln(cmd.ErrOrStderr(), "清单同步失败，使用已有清单："+term.SingleLine(warning.Error()))
	}
	selectors, err := collectionSelectors(cmd, args, r.Inventory)
	if err != nil {
		return "", err
	}
	return a.watchRun(ctx, r, bus, selectors, warning)
}

func logWatch(w io.Writer, summary string, cause error) {
	if summary != "" {
		fmt.Fprintln(w, term.SingleLine(summary))
	}
	if cause != nil && !errors.Is(cause, context.Canceled) {
		fmt.Fprintln(w, errText(cause))
	}
}
