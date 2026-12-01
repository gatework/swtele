package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/event"
	"github.com/gatework/netops/job"
	"github.com/gatework/netops/store/runs"
	"github.com/gatework/netops/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

// configs opens the backup directory of the flag, else of the
// configuration, defaulting to the collection's configs directory if present.
func (a *app) configs(ctx context.Context, r *bootstrap.Resources, flag string) (cfg workflow.Configs, ok bool, err error) {
	dir := cmp.Or(flag, r.ConfigsDir)
	if dir == "" {
		dir = filepath.Join(r.Data, "configs")
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		} else if err != nil {
			return nil, false, err
		}
	}
	c, err := bootstrap.Configs(ctx, dir)
	if err != nil {
		return nil, false, err
	}
	return c, true, nil
}

// collectOnce collects, imports and summarizes one run.
func (a *app) collectOnce(ctx context.Context, r *bootstrap.Resources, sel device.Selector, configs string, events workflow.CollectionEvents) (workflow.CollectResult, workflow.ImportResult, error) {
	cfg, _, err := a.configs(ctx, r, configs)
	if err != nil {
		return workflow.CollectResult{}, workflow.ImportResult{}, err
	}
	cr, ir, err := r.App.Collect(ctx, sel, cfg, events)
	if errors.Is(err, bootstrap.ErrNoCredentials) {
		return cr, ir, invalid("缺少设备凭据：请在 ~/.gatework/.env 中设置 NC_DEVICE_USERNAME 与 NC_DEVICE_PASSWORD（或按平台的 NC_<平台>_USERNAME/PASSWORD），未连接任何设备")
	}
	if errors.Is(err, workflow.ErrNoCollector) {
		return cr, ir, invalid("请在 ~/.gatework/swtele.yml 配置 inventory 设备清单和设备凭据")
	}
	return cr, ir, err
}

func (a *app) collectCmd() *cobra.Command {
	var configs string
	var maxAge time.Duration
	cmd := &cobra.Command{
		Use: "collect [选择器...]", Aliases: []string{"采集"}, Short: shortCollect,
		Example: "  swtele collect --select site=hq,role=access\n  swtele collect --json --quiet",
		RunE: func(cmd *cobra.Command, args []string) error {
			if a.batch != "" {
				return invalid("collect 创建新批次，不能同时指定 --batch")
			}
			if err := ncli.ValidateCollection(true, maxAge); err != nil {
				return err
			}
			sel, err := deviceSelection(cmd, args)
			if err != nil {
				return err
			}
			if !a.quiet {
				fmt.Fprintln(cmd.ErrOrStderr(), "正在读取采集目标与台账…")
			}
			r, err := a.online(cmd.Context())
			if err != nil {
				return err
			}
			if maxAge > 0 {
				v, err := r.App.CollectionBase(cmd.Context(), false)
				if err != nil {
					return err
				}
				v, err = a.acquire(cmd, &session{v: v, r: r}, &refreshSpec{on: true, maxAge: maxAge, configs: configs}, sel)
				if err != nil {
					return err
				}
				if a.json {
					return a.invocation.WriteResult(map[string]any{"path": r.Data, "batch": v.Manifest.Batch}, a.evidence)
				}
				_, err = fmt.Fprintln(a.out(), term.SingleLine(r.Data))
				return err
			}
			return a.collectAll(cmd, r, sel, configs)
		},
	}
	ncli.CollectionFlags(cmd.Flags(), nil, &maxAge)
	cmd.Flags().StringArray("select", nil, "包含匹配设备，可重复")
	cmd.Flags().StringVar(&configs, "configs", "", flagConfigs)
	return cmd
}

func (a *app) collectAll(cmd *cobra.Command, r *bootstrap.Resources, sel device.Selector, configs string) error {
	events, finish := a.collectionProgress(cmd, a.quiet || a.json)
	cr, ir, err := a.collectOnce(cmd.Context(), r, sel, configs, events)
	finish()
	if cmd.Context().Err() != nil {
		return cmd.Context().Err()
	}
	a.incomplete = len(cr.Failed) > 0 || len(cr.Partial) > 0 || len(ir.Unsupported) > 0
	if a.json {
		if writeErr := a.invocation.WriteResult(map[string]any{"selected": cr.Devices, "collected": cr.Collected, "failed": cr.Failed, "partial": cr.Partial, "batch": ir.Manifest.Batch, "path": r.Data, "endpoints": ir.Endpoints, "moves": len(ir.Moves)}, cr.Receipts); writeErr != nil {
			return writeErr
		}
	} else if cr.Devices > 0 {
		diag := cmd.ErrOrStderr()
		if len(cr.Partial) > 0 {
			fmt.Fprintf(diag, "本次证据不完整 %d 台\n", len(cr.Partial))
		}
		for _, h := range cr.Failed {
			fmt.Fprintf(diag, "采集失败：%s\n", term.SingleLine(h))
		}
		if ir.Manifest.Batch != "" {
			if !a.quiet {
				fmt.Fprintf(diag, "批次 %s：解析 %d 台，终端 %d 个，迁移 %d 个\n", ir.Manifest.Batch, ir.Decoded, ir.Endpoints, len(ir.Moves))
			}
			if _, writeErr := fmt.Fprintln(a.out(), term.SingleLine(r.Data)); writeErr != nil {
				return writeErr
			}
		}
	}
	return err
}

func (a *app) collectionProgress(cmd *cobra.Command, quiet bool) (workflow.CollectionEvents, func()) {
	if quiet {
		return workflow.CollectionEvents{}, func() {}
	}
	p := term.NewBatchProgress(cmd.Context(), cmd.ErrOrStderr(), a.env.Environ["TERM"] == "dumb")
	return workflow.CollectionEvents{Targets: func(n int) { p.Begin("采集设备回显", n) }, Started: p.Start, Finished: p.Finish}, p.Close
}

func (a *app) watchCmd() *cobra.Command {
	var every string
	var once bool
	cmd := &cobra.Command{
		Use: "watch [选择器...]", Aliases: []string{"巡检"}, Short: shortWatch,
		Example: "  swtele watch --every @every 4h\n  swtele watch --every '0 */2 * * *' role=core",
		RunE: func(cmd *cobra.Command, args []string) error {
			sel, err := deviceSelection(cmd, args)
			if err != nil {
				return err
			}
			r, err := a.online(cmd.Context())
			if err != nil {
				return err
			}
			expr := every
			if expr == "" {
				expr = r.Config.Schedule
			}
			if expr == "" {
				expr = "@every 4h"
			}
			spec, err := job.ParseSpec(expr, time.Local)
			if err != nil {
				return invalid("无效的计划 %q：%w", expr, err)
			}
			bus, err := a.bus(r)
			if err != nil {
				return err
			}
			hist, err := runs.Open(filepath.Join(r.Data, "runs"), 200)
			if err != nil {
				return err
			}
			j := job.Job{Name: "swtele.watch", Spec: spec, Timeout: 6 * time.Hour,
				Run: func(ctx context.Context) (string, error) { return a.watchRun(ctx, r, bus, sel) }}
			s, err := job.NewScheduler([]job.Job{j}, job.Options{History: hist, Events: bus, Source: "swtele"})
			if err != nil {
				return err
			}
			if once {
				return a.writeWatchResult(s.RunNow(cmd.Context(), j))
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
		},
	}
	cmd.Flags().StringArray("select", nil, "包含匹配设备，可重复")
	cmd.Flags().StringVar(&every, "every", "", flagEvery)
	cmd.Flags().BoolVar(&once, "once", false, flagOnce)
	return cmd
}

// writeWatchResult reports a single run and maps its status to the command result.
func (a *app) writeWatchResult(run job.Run) error {
	var err error
	if a.json {
		err = a.invocation.WriteResult(run, nil)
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
func (a *app) watchRun(ctx context.Context, r *bootstrap.Resources, bus *event.Bus, sel device.Selector) (string, error) {
	cr, ir, err := a.collectOnce(ctx, r, sel, "", workflow.CollectionEvents{})
	if err != nil {
		return "", err
	}
	v, err := r.App.Open(ctx, ir.Manifest.Batch, true)
	if err != nil {
		return "", err
	}
	res, err := v.Assess(ctx, r.Policy, func(d *swtele.Device) bool {
		_, renewed := slices.BinarySearch(ir.Manifest.Refreshed.Hosts, d.Identity.Mgmt.String())
		return renewed
	})
	if err != nil {
		return "", err
	}
	now := a.env.Now()
	var events []event.Event
	high := 0
	for _, f := range filter(res, assess.SeverityHigh, "") {
		high++
		e, err := event.New(event.Event{Kind: event.KindComplianceViolation, Severity: f.Severity, At: now, Source: "swtele",
			Subject: f.Subject.String(), Summary: string(f.Rule) + "：" + f.Title, Fields: f.Fields})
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
	if len(cr.Failed) > 0 || len(cr.Partial) > 0 {
		return "", fmt.Errorf("采集 %d/%d 台，失败 %d 台，部分采集 %d 台", cr.Collected, cr.Devices, len(cr.Failed), len(cr.Partial))
	}
	return fmt.Sprintf("采集 %d/%d 台，批次 %s，高危发现 %d，终端迁移 %d", cr.Collected, cr.Devices, ir.Manifest.Batch, high, len(ir.Moves)), nil
}
