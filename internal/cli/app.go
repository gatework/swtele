// Package cli is the Chinese command line of swtele.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/swtele"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/cli/settings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"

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
	command      *cobra.Command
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
	quiet        bool
	res          *bootstrap.Resources
	// refresh holds runtime query and collection options for each command.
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
	ncli.ApplySections(root,
		ncli.Section{ID: "data", Title: "证据与采集", Commands: []string{"cache", "snapshot", "ledger", "collect", "watch"}},
		ncli.Section{ID: "network", Title: "网络与设备", Commands: []string{"inventory", "network", "assets", "devices", "device", "port", "locate", "history", "endpoints", "discover", "path", "topology"}},
		ncli.Section{ID: "inspection", Title: "运行检查", Commands: []string{"capacity", "errors", "flap", "health", "optics", "report", "risk", "trend"}},
		ncli.Section{ID: "settings", Title: "工具设置", Commands: []string{"settings"}},
	)
	a.invocation = ncli.Configure(root)
	a.command = root
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	_, err := ncli.Execute(ctx, root)
	if a.readErr != nil {
		if err == nil || errors.Is(err, errFindings) {
			err = a.readErr
		} else {
			err = errors.Join(err, a.readErr)
		}
	}
	switch {
	case err == nil && a.thresholdHit:
		return ExitFindings
	case err == nil:
		return ncli.ExitCode(nil)
	case errors.Is(err, context.Canceled):
		if _, committed := errors.AsType[*workflow.BatchCommittedError](err); committed {
			fmt.Fprintln(env.Stderr, errText(err))
		}
		return ncli.ExitCode(err)
	case errors.Is(err, errFindings):
		return ExitFindings
	default:
		fmt.Fprintln(env.Stderr, errText(err))
		return ncli.ExitCode(err)
	}
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use: "swtele", Short: shortRoot, Long: longRoot, Example: rootExamples, Version: ncli.Version(),
		SilenceErrors: true, SilenceUsage: true,
	}
	root.PersistentFlags().IntVar(&a.parallel, "parallel", 0, "在线采集并发设备数")
	root.PersistentFlags().BoolVar(&a.offline, "offline", false, "只读取本地证据")
	root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if err := validateOutputFormat(cmd); err != nil {
			return err
		}
		if err := validateQuery(cmd, args); err != nil {
			return err
		}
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
		if cmd.Name() == "collect" || cmd.Name() == "watch" || sp != nil && (sp.live || sp.collect) {
			return invalid("在线采集与 --offline 或 --batch 冲突")
		}
		return nil
	}
	root.PersistentFlags().StringVar(&a.environment, "environment", "", "设备清单与缓存所属环境")
	root.PersistentFlags().StringVar(&a.envFile, "env-file", "", "凭据文件")
	root.PersistentFlags().StringVar(&a.config, "settings", "", "工具运行设置 YAML 文件")
	root.PersistentFlags().BoolVar(&a.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	root.PersistentFlags().StringVar(&a.batch, "batch", "", flagBatch)
	root.PersistentFlags().BoolVar(&a.quiet, "quiet", false, "隐藏采集进度和成功提示")
	root.PersistentFlags().BoolVar(&a.json, "json", false, flagJSON)
	rf := a.refreshable
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	ledger := &cobra.Command{Use: "ledger", Short: "管理设备台账批次"}
	ledger.AddCommand(a.buildCmd(), a.batchesCmd(), a.diffCmd())
	root.AddCommand(settings.Command(nboot.Env{App: "swtele", Environ: a.env.Environ, Home: a.env.Home}, bootstrap.ValidateSettings))
	root.AddCommand(a.cacheCommand(cachecmd.Command), a.cacheCommand(cachecmd.Snapshots), ledger, a.inventoryCmd(), a.networkCmd(),
		rf(a.devicesCmd(), dimsAll, nil), rf(a.deviceCmd(), dimsAll, nil),
		rf(a.portCmd(), dimsPorts, nil), rf(a.errorsCmd(), dimsErrors, nil), rf(a.opticsCmd(), dimsOptics, nil),
		rf(a.locateCmd(), dimsLocate, endpointDevices), rf(a.endpointsCmd(), dimsLocate, nil), rf(a.pathCmd(), dimsPath, endpointDevices),
		rf(a.topologyCmd(), dimsTopology, neighbors), rf(a.discoverCmd(), dimsTopology, nil),
		rf(a.riskCmd(), dimsAll, nil), rf(a.reportCmd(), dimsAll, nil), a.historyCmd(), selectable(a.trendCmd()), selectable(a.collectCmd()), selectable(a.watchCmd()),
		rf(a.capacityCmd(), dimsCapacity, nil), a.assetsCmd(),
		rf(a.findingsCmd("flap [选择器...]", "抖动", shortFlap, []string{"flap."}, "  swtele flap role=core"), dimsFlap, nil),
		rf(a.findingsCmd("health [选择器...]", "运行", shortHealth, []string{"health.", "stack.", "lag.", "routing.", "stp."}, "  swtele health --severity high"), dimsHealth, nil))
	a.registerArchive(root)
	return root
}

func (a *app) cacheCommand(group cachecmd.Factory) *cobra.Command {
	parent := group(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		if a.batch != "" {
			return cachecmd.Scope{}, invalid("--batch 指定历史台账，环境缓存操作不能与其同时使用")
		}
		profile, members, err := bootstrap.CacheMembers(cmd.Context(), nboot.Env{Home: a.env.Home, Environ: a.env.Environ}, bootstrap.Settings{Path: a.config, Environment: a.environment, Disabled: a.noSettings})
		if err != nil {
			return cachecmd.Scope{}, err
		}
		if profile == nil {
			return cachecmd.Scope{}, invalid("请使用 --environment 指定设备环境")
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		ids := selection{flags: sel}.inventory(members)
		inv, _ := device.New(ids)
		return cachecmd.Scope{Profile: *profile, Members: inv}, nil
	})
	parent.PersistentFlags().StringArray("select", nil, "设备选择器，可重复")
	if parent.Name() == "cache" {
		status, _, _ := parent.Find([]string{"status"})
		var collection bool
		status.Flags().BoolVar(&collection, "collection", false, "查看台账观测时间、维度覆盖和最近采集失败原因")
		shared := status.RunE
		status.RunE = func(cmd *cobra.Command, args []string) error {
			if collection || a.batch != "" {
				return a.collectionStatus(cmd)
			}
			return shared(cmd, args)
		}
	}
	return parent
}

// load wires the resources once per run.
func (a *app) load(ctx context.Context) (*bootstrap.Resources, error) {
	return a.loadResources(ctx, false)
}

func (a *app) loadResources(ctx context.Context, query bool) (*bootstrap.Resources, error) {
	return a.resources(ctx, query, a.batch != "")
}

func (a *app) resources(ctx context.Context, query, pinned bool) (*bootstrap.Resources, error) {
	return a.openResources(ctx, bootstrap.Settings{Query: query, Pinned: pinned, ReadOnly: query})
}

func (a *app) openResources(ctx context.Context, opts bootstrap.Settings) (*bootstrap.Resources, error) {
	if a.res != nil {
		return a.res, nil
	}
	opts.Parallel, opts.Path, opts.EnvFile, opts.Environment, opts.Disabled, opts.Offline = a.parallel, a.config, a.envFile, a.environment, a.noSettings, a.offline
	r, err := bootstrap.LoadSettings(ctx, nboot.Env{Environ: a.env.Environ, Home: a.env.Home}, opts)
	if errors.Is(err, bootstrap.ErrNoDataDir) {
		return nil, invalid("无法确定数据目录，请设置 HOME 或 data_dir")
	}
	if err != nil {
		return nil, err
	}
	r.App.Now = a.env.Now
	a.res = r
	return r, nil
}

// friendly translates the errors an operator can act on.
func friendly(err error) error {
	switch {
	case errors.Is(err, ledger.ErrNoBatch):
		return errors.New("还没有台账批次，请先运行 swtele ledger build --snapshot ID")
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

func validateQuery(cmd *cobra.Command, args []string) error {
	switch cmd.CommandPath() {
	case "swtele path", "swtele locate", "swtele path access", "swtele history":
		for _, q := range args {
			if ip, e := netip.ParseAddr(q); e == nil && ip.Zone() == "" {
				continue
			}
			if m, e := swtele.ParseMAC(q); e == nil && !m.IsZero() {
				continue
			}
			return invalid("无法识别地址 %q，请输入 IP 或 MAC 地址", q)
		}
	}
	for _, flag := range []struct {
		name     string
		min, max int
	}{
		{"score-below", 0, 100}, {"limit", 0, math.MaxInt}, {"hops", 0, math.MaxInt}, {"free-below", 0, math.MaxInt}, {"idle-days", 1, int(math.MaxInt64 / int64(24*time.Hour))}, {"batches", 1, math.MaxInt}, {"macs-above", 0, math.MaxInt}, {"moves-above", 0, math.MaxInt}, {"vlan", 0, 4094}, {"vni", 0, 16777215},
	} {
		if !cmd.Flags().Changed(flag.name) {
			continue
		}
		n, err := cmd.Flags().GetInt(flag.name)
		if err != nil {
			return err
		}
		if n < flag.min || n > flag.max {
			return invalid("--%s 取值超出范围", flag.name)
		}
	}
	for _, bound := range []struct {
		name     string
		min, max float64
	}{
		{"cpu-above", 0, 100}, {"mem-above", 0, 100}, {"util-above", 0, 100}, {"rate-above", 0, 1},
		{"margin-below", -math.MaxFloat64, math.MaxFloat64}, {"abnormal-margin", -math.MaxFloat64, math.MaxFloat64}, {"abnormal-spread", 0, math.MaxFloat64},
	} {
		if cmd.Flags().Changed(bound.name) {
			n, err := cmd.Flags().GetFloat64(bound.name)
			if err != nil {
				return err
			}
			if !(n >= bound.min && n <= bound.max) {
				return invalid("--%s 取值超出范围，需要有效的有限数值", bound.name)
			}
		}
	}
	return nil
}
