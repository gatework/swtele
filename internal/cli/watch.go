package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/admission"
	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/store/runs"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/locate"
)

func (a *app) watchCmd() *cobra.Command {
	var every string
	var once bool
	var rounds int
	cmd := &cobra.Command{
		Use: "watch [选择器...]", Aliases: []string{"巡检"}, Short: shortWatch,
		Example: "  swtele watch --all --every '@every 4h'\n  swtele watch --every '0 */2 * * *' role=core",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runWatch(cmd, args, every, once, rounds)
		},
	}
	ncli.KindFlag(cmd)
	cmd.Flags().StringArray("dimension", nil, "每轮只采集指定运行维度及依赖，可重复")
	setDimensionChoices(cmd)
	cmd.Flags().Bool("all", false, "明确巡检所有设备，可用 --exclude 排除设备")
	cmd.Flags().StringVar(&every, "every", "", flagEvery)
	cmd.Flags().BoolVar(&once, "once", false, flagOnce)
	cmd.Flags().IntVar(&rounds, "rounds", 0, "立即采集一轮，按计划继续到指定轮数后退出")
	cmd.MarkFlagsMutuallyExclusive("rounds", "once")
	return cmd
}

// A module schedule or --every overrides the default sampling period.
// TTL overrides control reuse only, never how often the scheduler wakes.
func watchPeriod(kind string, dims []evidence.Dimension) time.Duration {
	if kind == "running-config" {
		return nboot.DefaultConfigTTL
	}
	fast := bootstrap.FastDimensions()
	for _, dim := range dims {
		if slices.Contains(fast, dim) {
			return nboot.DefaultFastTTL
		}
	}
	return nboot.DefaultRuntimeTTL
}

func (a *app) runWatch(cmd *cobra.Command, args []string, every string, once bool, rounds int) error {
	if cmd.Flags().Changed("rounds") && rounds < 1 {
		return invalid("--rounds 必须为正整数")
	}
	kind, dims, err := collectionScope(cmd, "", 0)
	if err != nil {
		return err
	}
	sel, err := collectionSelection(cmd, args, false)
	if err != nil {
		return err
	}
	r, err := a.openResources(cmd.Context(), bootstrap.Settings{Kind: kind, ExistingInventory: len(dims) > 0})
	if err != nil {
		return err
	}
	if a.offline {
		return invalid("watch 需要在线采集，与 --offline 冲突")
	}
	period := watchPeriod(kind, dims)
	expr := cmp.Or(every, r.Config.Schedule, "@every "+period.String())
	spec, err := r.Config.WatchSchedule(expr)
	if err != nil {
		return invalid("无效的计划 %q：%w", expr, err)
	}
	if !once && rounds != 1 && spec.Next(a.env.Now()).IsZero() {
		return invalid("计划中没有下一次巡检时间")
	}
	bus, err := a.bus(r)
	if err != nil {
		return err
	}
	var hist *runs.History
	if dir := r.JobsDir(); dir != "" {
		hist, err = runs.OpenDir(dir, watchReceiptLimit)
	} else {
		hist, err = runs.Open(filepath.Join(r.Data, "runs"), watchReceiptLimit)
	}
	if err != nil {
		return err
	}
	diag := ncli.CheckedWriter(cmd.ErrOrStderr())
	j := job.Job{Name: "swtele.watch", Spec: spec, Timeout: 6 * time.Hour,
		Run: func(ctx context.Context) (string, error) {
			return a.scheduledCollection(admission.Scheduled(ctx), r, diag, sel, bus, dims)
		}}
	opts := job.Options{History: hist, Events: bus, Source: "swtele"}
	return a.scheduleWatch(cmd.Context(), j, opts, diag, once, rounds)
}

// The scheduler emits warnings after Job.Run returns. Stop immediately if
// one of those writes fails, before the next interval can start.
type watchLog struct {
	out  *ncli.OutputWriter
	stop context.CancelFunc
}

func (w watchLog) Write(p []byte) (int, error) {
	n, err := w.out.Write(p)
	if err != nil {
		w.stop()
	}
	return n, err
}

func (a *app) scheduleWatch(parent context.Context, j job.Job, opts job.Options, diag *ncli.OutputWriter, once bool, rounds int) error {
	ctx, stop := context.WithCancel(parent)
	defer stop()
	logger, err := nboot.Logger(watchLog{diag, stop}, "warn", a.json)
	if err != nil {
		return err
	}
	opts.Logger = logger
	history := &watchHistory{History: opts.History}
	if opts.History != nil {
		opts.History = history
	}
	// The scheduler runs this one job serially and waits for it before returning.
	var lastSummary string
	var cause error
	run := j.Run
	j.Run = func(ctx context.Context) (string, error) {
		a.lastWatch = watchPublication{}
		lastSummary, cause = run(ctx)
		cause = collectionDiagnostic(cause)
		if !once && rounds == 0 {
			if a.json {
				logger.WarnContext(ctx, "watch round", "module", bootstrap.App, "request_id", term.RequestID(ctx), "summary", lastSummary, "reason", watchReason(cause))
			} else {
				logWatch(diag, lastSummary, cause)
			}
		}
		if diag.Err() != nil {
			stop()
		}
		return lastSummary, cause
	}
	s, err := job.NewScheduler([]job.Job{j}, opts)
	if err != nil {
		return err
	}
	runNow := func(ctx context.Context) (job.Run, error) {
		receipt := s.RunNow(ctx, j)
		return history.receipt(receipt), errors.Join(cause, history.err)
	}
	if once {
		run, err := runNow(ctx)
		return errors.Join(a.writeWatchResult(run, err), diag.Err())
	}
	if rounds > 0 {
		err = a.watchRounds(ctx, rounds, j.Spec, runNow)
	} else {
		out := ncli.CheckedWriter(a.out())
		if a.json {
			logger.WarnContext(ctx, "watch started", "module", bootstrap.App, "request_id", term.RequestID(ctx), "schedule", j.Spec.String())
		} else if _, err := fmt.Fprintf(out, "按计划 %s 定时采集与评估，Ctrl-C 结束\n", term.SingleLine(j.Spec.String())); err != nil {
			return fmt.Errorf("输出巡检计划：%w", err)
		}
		err = s.Run(ctx)
	}
	// A broken diagnostic stream stops scheduling, but is not a user interrupt.
	if writeErr := diag.Err(); writeErr != nil {
		return errors.Join(parent.Err(), cause, history.err, fmt.Errorf("输出巡检日志：%w", writeErr))
	}
	if a.json && rounds == 0 && errors.Is(err, context.Canceled) {
		result := map[string]any{"job": j.Name, "status": job.StatusCancelled}
		if last := history.receipt(job.Run{Summary: lastSummary}); last.Summary != "" {
			result["summary"] = last.Summary
		}
		err = errors.Join(err, a.invocation.WriteResult(result, nil))
	}
	if rounds == 0 && errors.Is(cause, context.Canceled) {
		err = errors.Join(err, cause, history.err)
	}
	return err
}

// writeWatchResult reports a single run and maps its status to the command result.
func (a *app) writeWatchResult(run job.Run, cause error) error {
	var err error
	if a.json {
		err = a.invocation.WriteResult(struct {
			job.Run
			watchPublication
			Reason string `json:"reason,omitempty"`
		}{run, a.lastWatch, watchReason(cause)}, nil)
	} else {
		_, err = fmt.Fprintf(a.out(), "%s：%s %v\n", run.Status, run.Summary, run.Codes)
	}
	switch run.Status {
	case job.StatusSucceeded:
		return err
	case job.StatusCancelled:
		return errors.Join(context.Canceled, cause, err)
	case job.StatusFailed:
		if cause == nil {
			cause = fmt.Errorf("巡检失败：%v", run.Codes)
		}
		return errors.Join(cause, err)
	default:
		return errors.Join(fmt.Errorf("未知巡检状态：%q", run.Status), err)
	}
}

// The scheduler result can be persisted or returned to another application.
// Report stable failure classes, never the underlying device or producer error.
func watchReason(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return "巡检已取消"
	}
	codes := failure.Classify(err)
	if slices.Contains(codes, failure.CodeIncomplete) {
		return "采集失败或证据不完整"
	}
	return fmt.Sprintf("巡检失败：%v", codes)
}

// bus publishes events to the configured routes (events file, webhook).
func (a *app) bus(r *bootstrap.Resources) (*event.Bus, error) {
	return event.NewBus(r.Routes...)
}

// watchRun is one scheduled run: collect, import, assess, and publish the
// high findings and endpoint moves.
func (a *app) watchRun(ctx context.Context, r *bootstrap.Resources, bus *event.Bus, selectors device.Selector, syncErr error) (string, error) {
	cr, ir, collectErr := a.collectOnce(ctx, r, selectors, "", workflow.CollectionEvents{}, syncErr)
	return a.evaluateRound(ctx, r, bus, cr, ir, collectErr)
}

func (a *app) evaluateRound(ctx context.Context, r *bootstrap.Resources, bus *event.Bus, cr workflow.CollectResult, ir workflow.ImportResult, collectErr error) (string, error) {
	a.lastWatch = watchPublication{LedgerBatch: ir.Manifest.Batch, CollectionID: cr.CollectionID, ProjectionStatus: cr.ProjectionStatus}
	if ir.Manifest.Batch == "" {
		return "", errors.Join(collectErr, a.deliverAlerts(ctx, r, bus))
	}
	summary := fmt.Sprintf("采集 %d/%d 台，批次 %s", cr.Collected, cr.Devices, ir.Manifest.Batch)
	if len(cr.Failed)+len(cr.Partial) != 0 {
		summary += fmt.Sprintf("，失败 %d 台，部分 %d 台", len(cr.Failed), len(cr.Partial))
	}
	sources := sourceGaps(ir.Manifest.CollectionSources)
	if sources != nil {
		summary += "，采集来源不完整"
	}
	gaps := errors.Join(partialCollection(cr), sources)
	if gaps != nil {
		gaps = failure.Wrap(failure.CodeIncomplete, "采集失败或证据不完整", gaps)
	}
	if collectErr != nil {
		// Archiving or cleanup can fail after publication. The pinned view
		// still supports device alerts, but movement history may be missing.
		summary += "，发布后处理失败"
		if ctx.Err() != nil || errors.Is(collectErr, context.Canceled) || cr.View == nil || ir.Manifest.Refreshed == nil {
			return summary, errors.Join(collectErr, gaps, ctx.Err())
		}
	}
	s := &session{v: cr.View, r: r}
	for _, d := range cr.View.Ledger.Devices() {
		if _, renewed := slices.BinarySearch(ir.Manifest.Refreshed.Hosts, d.Identity.Mgmt.String()); renewed {
			s.devs = append(s.devs, d)
		}
	}
	res, err := s.assess(ctx)
	if err != nil {
		return summary, errors.Join(collectErr, gaps, collectionError(ir.Manifest.Batch, "巡检评估", err))
	}
	high := filter(res, assess.SeverityHigh, "")
	nHigh := len(high)
	legacy, note, decisionErr := a.watchAlerts(ctx, s, bus, res, high)
	events, buildErr := watchEvents(ir.Manifest.At, legacy, ir.Moves)
	for i := range events {
		e := &events[i]
		e.Fields = append(slices.Clone(e.Fields), evidence.Field{Key: "ledger_batch", Value: ir.Manifest.Batch})
		if cr.CollectionID != "" {
			e.Fields = append(e.Fields, evidence.Field{Key: "collection_id", Value: cr.CollectionID})
		}
		e.ID = evidence.NewHasher("swtele/watch/v1").String("ledger_batch", ir.Manifest.Batch).String("event", e.ID).Sum().Short()
	}
	summary += fmt.Sprintf("，高危发现 %d", nHigh) + note
	if collectErr == nil || len(ir.Moves) > 0 {
		summary += fmt.Sprintf("，终端迁移 %d", len(ir.Moves))
	}
	eventErr := errors.Join(decisionErr, buildErr, bus.Publish(ctx, events...))
	return summary, errors.Join(collectErr, gaps, collectionError(ir.Manifest.Batch, "发布巡检事件", eventErr))
}

// Report malformed events without dropping unrelated notifications from the same run.
func watchEvents(now time.Time, high []assess.Finding, moves []locate.Move) ([]event.Event, error) {
	events := make([]event.Event, 0, len(high)+len(moves))
	var failures []error
	add := func(e event.Event) {
		e.At, e.Source = now, "swtele"
		built, err := event.New(e)
		if err != nil {
			failures = append(failures, fmt.Errorf("构造巡检事件 %s：%w", e.Kind, err))
			return
		}
		events = append(events, built)
	}
	for _, f := range high {
		add(event.Event{
			Kind: event.KindComplianceViolation, Severity: f.Severity,
			Device: findingField(f, "mgmt"), Subject: f.Subject.String(),
			Summary: string(f.Rule) + "：" + f.Title, Fields: append(slices.Clone(f.Fields), evidence.Field{Key: "rule", Value: string(f.Rule)}),
		})
	}
	for _, m := range moves {
		add(event.Event{
			Kind: "endpoint.moved", Severity: assess.SeverityInfo, Subject: m.IP + " " + m.MAC,
			Summary: "终端迁移：" + m.From.Device + " " + m.From.Port + " → " + m.To.Device + " " + m.To.Port,
		})
	}
	return events, errors.Join(failures...)
}

func (a *app) scheduledCollection(ctx context.Context, r *bootstrap.Resources, diag io.Writer, sel selection, bus *event.Bus, dims []evidence.Dimension) (string, error) {
	if a.env.WatchLimits != nil {
		limited, err := a.env.WatchLimits(ctx)
		if err != nil {
			return "", err
		}
		ctx = limited
	}
	ctx, finish, err := nboot.BeginRefresh(ctx, r.Environment, "swtele", r.Config.Parallel, true)
	if err != nil {
		return "", err
	}
	defer finish()
	warning, err := r.PrepareWatch(ctx, a.env.Now())
	if err != nil {
		return "", err
	}
	if warning != nil {
		if a.json {
			ncli.OperationLogger(ctx).WarnContext(ctx, "using saved inventory", "module", bootstrap.App, "reason", failure.Primary(warning).String())
		} else {
			fmt.Fprintln(diag, "清单同步失败，使用已有清单："+failure.Primary(warning).String())
		}
	}
	if len(dims) > 0 {
		base, err := r.App.CollectionBase(ctx, false)
		if err != nil {
			return "", err
		}
		var age time.Duration
		if r.Environment != nil && r.Environment.Paths.Dir != "" {
			age = r.Environment.RuntimeTTL
		}
		_, targets, err := r.DimensionPlan(ctx, base, dims, age, sel.positional, sel.flags)
		if err != nil {
			return "", err
		}
		res, v, err := a.refreshAndPublish(ctx, r, r.App, base, workflow.RefreshRequest{Fleet: true, ExplicitDimensions: true, Devices: targets, Dims: dims, Inventory: true, MaxAge: age})
		// A partial probe may have inherited successful but old dimensions in
		// the durable ledger. Only the current acquisition can drive alerts.
		if v != nil && res.Batch != "" {
			v = v.ForDevices(res.Current, r.Inventory.All())
		}
		return a.evaluateRound(ctx, r, bus, dimensionResult(len(targets), res, v), res.Import, err)
	}
	selectors, err := r.CollectionSelector(ctx, sel.positional, sel.flags)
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
		fmt.Fprintln(w, watchReason(cause))
	}
}
