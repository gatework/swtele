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

// Env is the process environment of a run.
type Env struct {
	Stdout, Stderr io.Writer
	Environ        map[string]string
	Home           string
	Now            func() time.Time
}

type app struct {
	invocation   *ncli.Invocation
	noSettings   bool
	envFile      string
	env          Env
	config       string
	batch        string
	json         bool
	quiet        bool
	snapshot     string
	evidence     any
	incomplete   bool
	thresholdHit bool
	failOn       string
	parallel     int
	res          *bootstrap.Resources
	// refresh binds acquisition requirements to the analyses that consume them.
	refresh map[*cobra.Command]*refreshSpec
}

// Run executes args and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	stdout := ncli.CheckedWriter(env.Stdout)
	env.Stdout = stdout
	a := &app{env: env}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	a.invocation = ncli.Configure(root)
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	switch {
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return 130
	case stdout.Err() != nil:
		fmt.Fprintln(env.Stderr, "写入标准输出失败：", stdout.Err())
		return ExitError
	case err == nil:
		return ncli.Outcome(a.incomplete, a.thresholdHit)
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
		Use: "swtele", Short: shortRoot, Long: longRoot, Version: ncli.Version(), Example: rootExamples,
		SilenceErrors: true, SilenceUsage: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("fail-on") {
				if a.failOn == "" {
					return invalid("--fail-on 需要严重级")
				}
				if _, err := parseSeverity(a.failOn); err != nil {
					return err
				}
			}
			if sp := a.refresh[cmd]; sp != nil {
				if err := ncli.ValidateCollection(sp.on, sp.maxAge); err != nil {
					return err
				}
				if sp.on && (a.snapshot != "" || a.batch != "") {
					return invalid("--collect 与 --snapshot、--batch 不能同时使用")
				}
				if a.snapshot != "" && a.batch != "" {
					return invalid("--snapshot 与 --batch 不能同时使用")
				}
			}
			if cmd.Flags().Changed("parallel") && a.parallel <= 0 {
				return invalid("--parallel 必须为正整数")
			}
			return nil
		},
	}
	root.PersistentFlags().StringVar(&a.envFile, "env-file", "", "凭据文件")
	root.PersistentFlags().StringVar(&a.config, "settings", "", "工具运行设置 YAML 文件")
	root.PersistentFlags().BoolVar(&a.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	root.PersistentFlags().StringVar(&a.config, "config", "", flagConfig)
	root.PersistentFlags().StringVar(&a.batch, "batch", "", flagBatch)
	root.PersistentFlags().BoolVar(&a.json, "json", false, flagJSON)
	root.PersistentFlags().BoolVar(&a.quiet, "quiet", false, flagQuiet)
	root.PersistentFlags().IntVar(&a.parallel, "parallel", 0, flagParallel)
	rf := a.refreshable
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.MarkFlagsMutuallyExclusive("config", "no-settings")
	ledger := &cobra.Command{Use: "ledger", Short: "管理设备台账批次"}
	list := a.batchesCmd()
	list.Use = "list"
	ledger.AddCommand(a.importCmd(), list, a.rebuildCmd(), a.diffCmd())
	addGroup := func(id, title string, commands ...*cobra.Command) {
		root.AddGroup(&cobra.Group{ID: id, Title: title})
		for _, cmd := range commands {
			cmd.GroupID = id
			root.AddCommand(cmd)
		}
	}
	addGroup("data", "采集与数据", a.inventoryCmd(), a.collectCmd(), a.watchCmd(), ledger, a.collectionCmd())
	addGroup("queries", "设备与定位", rf(a.devicesCmd(), dimsAll), rf(a.deviceCmd(), dimsAll), a.assetsCmd(),
		rf(a.locateCmd(), dimsLocate), rf(a.endpointsCmd(), dimsLocate), rf(a.pathCmd(), dimsLocate),
		rf(a.topologyCmd(), dimsTopology), rf(a.discoverCmd(), dimsTopology), a.historyCmd())
	addGroup("checks", "检查与报表", rf(a.reportCmd(), dimsAll), rf(a.riskCmd(), dimsAll), a.trendCmd(),
		rf(a.portCmd(), dimsPorts), rf(a.errorsCmd(), dimsErrors), rf(a.opticsCmd(), dimsOptics), rf(a.capacityCmd(), dimsErrors),
		rf(a.findingsCmd("flap [选择器...]", "抖动", shortFlap, []string{"flap."}, "  swtele flap role=core"), dimsFlap),
		rf(a.findingsCmd("health [选择器...]", "运行", shortHealth, []string{"health.", "stack.", "lag.", "routing.", "stp."}, "  swtele health --severity high"), dimsHealth))
	addGroup("settings", "设置与工具", settings.Command(nboot.Env{App: "swtele", Environ: a.env.Environ, Home: a.env.Home}, settings.Schema[bootstrap.Config]))
	for old, path := range map[string]string{"import": "ledger import", "batches": "ledger list", "rebuild": "ledger rebuild", "diff": "ledger diff"} {
		root.AddCommand(ncli.RetiredCommand(old, "swtele "+path))
	}
	root.SetHelpCommandGroupID("settings")
	return root
}

// load wires the resources once per run.
func (a *app) load(ctx context.Context) (*bootstrap.Resources, error) {
	if a.res != nil {
		return a.res, nil
	}
	load := bootstrap.LoadSettings
	if a.snapshot != "" {
		load = bootstrap.LoadAnalysis
	}
	r, err := load(ctx, nboot.Env{Environ: a.env.Environ, Home: a.env.Home}, a.config, a.noSettings, a.parallel)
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

func (a *app) online(ctx context.Context) (*bootstrap.Resources, error) {
	r, err := a.load(ctx)
	if err != nil {
		return nil, err
	}
	env := nboot.Env{Environ: a.env.Environ, Home: a.env.Home}
	if err := r.EnableCollection(ctx, env, a.envFile, a.noSettings); err != nil {
		return nil, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
	}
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
		return errors.New("还没有台账批次。运行 swtele collect 在线采集，或用 swtele ledger import <快照目录> 导入已有回显")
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
