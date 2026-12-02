// Package cli is the Chinese command line of swtele.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/cli/settings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	nboot "github.com/gatework/netops/bootstrap"

	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitFindings = 3 // findings at or above --fail-on
	ExitUsage    = 2
	ExitError    = 1
)

var errFindings = errors.New("cli: findings at or above the threshold")

// Env is the process environment of a run.
type Env struct {
	Stdout, Stderr io.Writer
	Environ        map[string]string
	Home           string
	Now            func() time.Time
}

type app struct {
	parallel     int
	failOn       string
	thresholdHit bool
	readErr      error
	freshness    *queryFreshness
	invocation   *ncli.Invocation
	noSettings   bool
	offline      bool
	envFile      string
	env          Env
	config       string
	environment  string
	batch        string
	json         bool
	res          *bootstrap.Resources
	// refresh holds the --refresh settings of the analysis commands.
	refresh map[*cobra.Command]*refreshSpec
}

// Run executes args and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	a := &app{env: env}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return fmt.Errorf("%w: %w", ncli.ErrUsage, err) })
	a.invocation = ncli.Configure(root)
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	if a.readErr != nil {
		if err == nil || errors.Is(err, errFindings) {
			err = a.readErr
		} else {
			err = errors.Join(err, a.readErr)
		}
	}
	switch {
	case err == nil:
		return ncli.Outcome(false, a.thresholdHit)
	case errors.Is(err, context.Canceled):
		if _, committed := errors.AsType[*workflow.BatchCommittedError](err); committed {
			fmt.Fprintln(env.Stderr, errText(err))
		}
		return 130
	case errors.Is(err, errFindings):
		return ExitFindings
	case errors.Is(err, ncli.ErrUsage), errors.Is(err, nboot.ErrConfig), errors.Is(err, errFormat):
		fmt.Fprintln(env.Stderr, errText(err))
		return ExitUsage
	default:
		fmt.Fprintln(env.Stderr, errText(err))
		return ExitError
	}
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use: "swtele", Short: shortRoot, Long: longRoot, Version: ncli.Version(),
		SilenceErrors: true, SilenceUsage: true,
	}
	root.PersistentFlags().IntVar(&a.parallel, "parallel", 0, "在线采集并发设备数")
	root.PersistentFlags().BoolVar(&a.offline, "offline", false, "只读取本地证据")
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if cmd.Flags().Changed("parallel") && a.parallel <= 0 {
			return invalid("--parallel 必须大于 0")
		}
		if cmd.Flags().Changed("fail-on") {
			if a.failOn == "" {
				return invalid("--fail-on 需要严重级")
			}
			if _, err := parseSeverity(a.failOn); err != nil {
				return err
			}
		}
		if !a.offline && a.batch == "" {
			return nil
		}
		sp := a.refresh[cmd]
		if cmd.Name() == "collect" || cmd.Name() == "watch" || sp != nil && (sp.live || sp.on || sp.collect || sp.maxAge != "") {
			return invalid("在线采集与 --offline 或 --batch 冲突")
		}
		return nil
	}
	root.PersistentFlags().StringVar(&a.environment, "environment", "", "设备清单与缓存所属环境")
	root.PersistentFlags().StringVar(&a.envFile, "env-file", "", "凭据文件")
	root.PersistentFlags().StringVar(&a.config, "settings", "", "工具运行设置 YAML 文件")
	root.PersistentFlags().BoolVar(&a.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	root.PersistentFlags().StringVar(&a.config, "config", "", flagConfig)
	root.PersistentFlags().StringVar(&a.batch, "batch", "", flagBatch)
	root.PersistentFlags().BoolVar(&a.json, "json", false, flagJSON)
	rf := a.refreshable
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.MarkFlagsMutuallyExclusive("config", "no-settings")
	ledger := &cobra.Command{Use: "ledger", Short: "管理设备台账批次"}
	list := a.batchesCmd()
	list.Use = "list"
	ledger.AddCommand(a.importCmd(), list, a.rebuildCmd(), a.diffCmd())
	root.AddCommand(settings.Command(nboot.Env{App: "swtele", Environ: a.env.Environ, Home: a.env.Home}, settings.Schema[bootstrap.Config]))
	root.AddCommand(a.cacheCommand(), ledger, a.importCmd(), a.batchesCmd(),
		rf(a.devicesCmd(), dimsAll, nil), rf(a.deviceCmd(), dimsAll, nil),
		rf(a.portCmd(), dimsPorts, nil), rf(a.errorsCmd(), dimsErrors, nil), rf(a.opticsCmd(), dimsOptics, nil),
		rf(a.locateCmd(), dimsLocate, endpointDevices), rf(a.endpointsCmd(), dimsLocate, nil), rf(a.pathCmd(), dimsPath, endpointDevices),
		rf(a.topologyCmd(), dimsTopology, neighbors), rf(a.discoverCmd(), dimsTopology, nil),
		rf(a.riskCmd(), dimsAll, nil), rf(a.reportCmd(), dimsAll, nil), a.historyCmd(), a.diffCmd(), selectable(a.trendCmd()), selectable(a.collectCmd()), selectable(a.watchCmd()),
		rf(a.capacityCmd(), dimsCapacity, nil), a.assetsCmd(), a.rebuildCmd(),
		rf(a.findingsCmd("flap [选择器...]", "抖动", shortFlap, []string{"flap."}, "  swtele flap role=core"), dimsFlap, nil),
		rf(a.findingsCmd("health [选择器...]", "运行", shortHealth, []string{"health.", "stack.", "lag.", "routing.", "stp."}, "  swtele health --severity high"), dimsHealth, nil))
	return root
}

func (a *app) cacheCommand() *cobra.Command {
	parent := cachecmd.Command(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		if a.batch != "" {
			return cachecmd.Scope{}, invalid("--batch 指定历史台账，环境缓存操作不能与其同时使用")
		}
		profile, err := bootstrap.CacheEnvironment(cmd.Context(), nboot.Env{Home: a.env.Home, Environ: a.env.Environ}, bootstrap.Settings{Path: a.config, Environment: a.environment, Disabled: a.noSettings})
		if err != nil {
			return cachecmd.Scope{}, err
		}
		if profile == nil {
			return cachecmd.Scope{}, invalid("请使用 --environment 指定设备环境")
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return cachecmd.Scope{}, invalid("无效的设备选择器：%w", err)
		}
		return cachecmd.Open(cmd.Context(), *profile, sel, bootstrap.SupportsTelemetry)
	})
	parent.PersistentFlags().StringArray("select", nil, "设备选择器，可重复")
	return parent
}

// load wires the resources once per run.
func (a *app) load(ctx context.Context) (*bootstrap.Resources, error) {
	return a.loadResources(ctx, false)
}

func (a *app) loadResources(ctx context.Context, query bool) (*bootstrap.Resources, error) {
	if a.res != nil {
		return a.res, nil
	}
	r, err := bootstrap.LoadSettings(ctx, nboot.Env{Environ: a.env.Environ, Home: a.env.Home}, bootstrap.Settings{Workers: a.parallel, Path: a.config, EnvFile: a.envFile, Environment: a.environment, Disabled: a.noSettings, Offline: a.offline, Pinned: a.batch != "", Query: query})
	if errors.Is(err, bootstrap.ErrNoDataDir) {
		return nil, invalid("无法确定数据目录，请设置 HOME 或 data_dir")
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
	}
	r.App.Now = a.env.Now
	a.res = r
	return r, nil
}

func (a *app) view(ctx context.Context, withPrev bool) (*workflow.View, *bootstrap.Resources, error) {
	r, err := a.load(ctx)
	if err != nil {
		return nil, nil, err
	}
	v, err := r.App.Open(ctx, a.batch, withPrev)
	if err != nil {
		return nil, nil, friendly(err)
	}
	return v, r, nil
}

// friendly translates the errors an operator can act on.
func friendly(err error) error {
	switch {
	case errors.Is(err, ledger.ErrNoBatch):
		return errors.New("还没有台账批次，请先运行 swtele import <快照目录>")
	case errors.Is(err, workflow.ErrNoDevice):
		return fmt.Errorf("台账中找不到设备：%s", strings.TrimPrefix(err.Error(), "workflow: no such device: "))
	}
	return err
}

func parseSeverity(s string) (assess.Severity, error) {
	if s == "" {
		return assess.SeverityUnset, nil
	}
	sev, err := assess.ParseSeverity(s)
	if err != nil {
		return 0, invalid("无效的级别 %q", s)
	}
	return sev, nil
}
