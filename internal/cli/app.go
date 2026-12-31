// Package cli is the Chinese command line of swtele.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/patrol"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"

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
	Suite          bool
	Stdout, Stderr io.Writer
	Environ        map[string]string
	Home           string
	Now            func() time.Time
	// CollectionLimits is set only by the standalone foreground collect command.
	WatchLimits      func(context.Context) (context.Context, error)
	CollectionLimits func(context.Context, int) (context.Context, error)
	// Linked invocations use the current inventory without synchronizing Netdisco.
	existingInventory bool
	boundEnvironment  *string
	exportFormat      string
	exportOut         io.Writer
}

type app struct {
	summary         bool
	lastWatch       watchPublication
	command         *cobra.Command
	parallel        int
	failOn          string
	thresholdHit    bool
	historicalQuery bool
	readErr         error
	freshness       *queryFreshness
	invocation      *ncli.Invocation
	noSettings      bool
	offline         bool
	envFile         string
	env             Env
	config          string
	environment     string
	batch           string
	json            bool
	quiet           bool
	res             *bootstrap.Resources
	// refresh holds runtime query and collection options for each command.
	refresh map[*cobra.Command]*refreshSpec
}

// Run executes args and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	// Linked invocations have already passed operation and argument validation.
	if env.existingInventory {
		return (Entry{Args: args}).Run(ctx, env)
	}
	return Prepare(args).Run(ctx, env) //nolint:contextcheck // Prepare builds offline metadata only. Cobra receives ctx in Entry.Run.
}

// Run executes the already resolved entry without a second argument rewrite.
func (entry Entry) Run(ctx context.Context, env Env) (exitCode int) {
	args := entry.Args
	ctx = term.WithRequest(ctx)
	if env.Now == nil {
		env.Now = time.Now
	}
	delivery := ncli.NewDelivery(env.Stdout, env.Stderr)
	output := delivery.Output
	defer delivery.Finish(&exitCode)
	env.Stdout = output
	a := &app{env: env, summary: entry.summary}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return fmt.Errorf("%w: %w", ncli.ErrUsage, err) })
	(ncli.Workflows{
		Query:    []string{"inventory", "network", "assets", "devices", "device", "port", "locate", "endpoints", "discover", "path", "route", "topology"},
		Inspect:  []string{"patrol", "review", "situation", "telemetry", "duty", "intent", "drift", "measurement", "dependencies", "redundancy", "impact", "maintenance", "doctor", "diagnose", "silence", "capacity", "errors", "flap", "health", "optics", "report", "risk", "trend"},
		Collect:  []string{"collect", "watch"},
		Evidence: []string{"cache", "snapshot", "evidence", "ledger", "history"},
		Settings: []string{"settings"},
	}).Apply(root)
	a.invocation = ncli.Configure(root)
	a.command = root
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	cmd, err := ncli.Execute(ctx, root)
	if code, ok := patrol.ExitCode(err); ok {
		return code
	}
	// Flag and positional errors skip PersistentPreRunE.
	if err != nil {
		configureListResult(cmd)
	}
	// Linked clients do not receive terminal diagnostics. Preserve the exact
	// historical scope even when the requested rows have expired.
	if expired, ok := errors.AsType[*prunedBatchError](err); ok && a.env.existingInventory && a.json {
		err = errors.Join(err, a.invocation.WriteResult(nil, &queryFreshness{Mode: "ledger", Batch: expired.batch, Expired: []string{expired.batch}}))
	}
	if a.readErr != nil {
		if err == nil || errors.Is(err, errFindings) {
			err = a.readErr
		} else {
			err = errors.Join(err, a.readErr)
		}
	}
	err = a.readHint(ctx, output, err)
	err = publicError(err)
	ncli.ConfigureFailure(output, cmd, args, err)
	if status, ok := errors.AsType[reportedOutcomeError](err); ok && a.readErr == nil {
		return status.ExitStatus()
	}
	switch {
	case err == nil && a.thresholdHit:
		return ExitFindings
	case err == nil:
		return ncli.ExitCode(nil)
	case errors.Is(err, context.Canceled):
		if _, committed := errors.AsType[*workflow.BatchCommittedError](err); committed {
			a.printFailure(ctx, output, err)
		}
		return ncli.ExitCode(err)
	case errors.Is(err, errFindings):
		return ExitFindings
	default:
		a.printFailure(ctx, output, err)
		return ncli.ExitCode(err)
	}
}

func (a *app) printFailure(ctx context.Context, output *term.CommandOutput, err error) {
	if token, ok := output.FailureDiagnostic(ncli.ExitCode(err)); ok {
		if a.env.Stderr != nil {
			log, _ := nboot.Logger(a.env.Stderr, "error", true)
			log.ErrorContext(ctx, "command failed", "module", bootstrap.App, "request_id", term.RequestID(ctx), "issue", token, "exit_code", ncli.ExitCode(err))
		}
		return
	}
	message := errText(err)
	if a.env.Suite {
		message = strings.Replace(message, errUsageHint, "（运行 netops swtele --help 查看用法）", 1)
	}
	fmt.Fprintln(a.env.Stderr, message)
}

func validatePatrolFlags(cmd *cobra.Command) error {
	if cmd.Name() != "patrol" && cmd.Name() != "review" {
		return nil
	}
	for _, name := range []string{"batch", "settings", "no-settings", "env-file", "parallel", "fail-on"} {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("%w: patrol 不支持 --%s，请用 --environment 并按需指定 --before、--after", ncli.ErrUsage, name)
		}
	}
	return nil
}

func (a *app) commandPrefix() []string {
	if a.env.Suite {
		return []string{"netops", "swtele"}
	}
	return []string{"swtele"}
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use: "swtele", Short: shortRoot, Long: longRoot, Example: rootExamples, Version: ncli.Version(),
		SilenceErrors: true, SilenceUsage: true,
	}
	root.PersistentFlags().IntVar(&a.parallel, "parallel", 0, "在线采集并发设备数")
	root.PersistentFlags().BoolVar(&a.offline, "offline", false, "只读取本地证据")
	root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if err := validatePatrolFlags(cmd); err != nil {
			return err
		}
		a.historicalQuery = cmd.Flags().Changed("at")
		configureListResult(cmd)
		if err := validateQuery(cmd, args); err != nil {
			return err
		}
		if err := validateOutputFormat(cmd); err != nil {
			return err
		}
		if cmd.Flags().Changed("batch") && strings.TrimSpace(a.batch) == "" {
			return invalid("--batch 需要指定批次 ID，请用 ledger list 查看")
		}
		if cmd.Flags().Changed("parallel") && (a.parallel <= 0 || a.parallel > batch.MaxWorkers) {
			return invalid("--parallel 必须在 1 到 %d 之间", batch.MaxWorkers)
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
		dryRun, _ := cmd.Flags().GetBool("dry-run")
		if cmd.Name() == "collect" && (!dryRun || a.batch != "") || cmd.Name() == "watch" || sp != nil && (sp.live || sp.collect) {
			return invalid("在线采集与 --offline 或 --batch 冲突")
		}
		return nil
	}
	root.PersistentFlags().StringVar(&a.environment, "environment", "", "设备清单与缓存所属环境")
	root.PersistentFlags().StringVar(&a.envFile, "env-file", "", "凭据文件")
	root.PersistentFlags().StringVar(&a.config, "settings", "", "工具运行设置 YAML 文件")
	root.PersistentFlags().BoolVar(&a.noSettings, "no-settings", false, "仅跳过可选模块设置，保留环境配置与凭据")
	root.PersistentFlags().StringVar(&a.batch, "batch", "", flagBatch)
	root.PersistentFlags().BoolVar(&a.quiet, "quiet", false, "隐藏采集进度和成功提示")
	root.PersistentFlags().BoolVar(&a.json, "json", false, flagJSON)
	rf := a.refreshable
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	ledger := &cobra.Command{Use: "ledger", Short: "管理设备台账批次"}
	ledger.AddCommand(a.buildCmd(), a.batchesCmd(), a.diffCmd())
	root.AddCommand(patrol.ReviewCommand("swtele", Patrol, nboot.Env{App: "swtele", Home: a.env.Home, Environ: a.env.Environ}))
	root.AddCommand(patrol.Command("swtele", Patrol, nboot.Env{App: "swtele", Home: a.env.Home, Environ: a.env.Environ}))
	root.AddCommand(a.settingsCommand(), a.evidenceCmd(), a.diagnoseCmd(), a.dutyCmd(), a.situationCmd(), a.telemetryCmd(), a.doctorCmd(), a.silenceCmd())
	root.AddCommand(a.cacheCommand(cachecmd.Command), a.cacheCommand(cachecmd.Snapshots), ledger, a.inventoryCmd(), a.networkCmd(),
		rf(a.devicesCmd(), dimsAll, nil), rf(a.deviceCmd(), dimsAll, nil),
		rf(a.portCmd(), dimsPorts, nil), rf(a.errorsCmd(), dimsErrors, nil), rf(a.opticsCmd(), dimsOptics, nil),
		rf(a.routeCmd(), dimsRoute, nil), rf(a.locateCmd(), dimsLocate, endpointDevices), rf(a.endpointsCmd(), dimsLocate, nil), rf(a.pathCmd(), dimsPath, endpointDevices),
		rf(a.topologyCmd(), dimsTopology, neighbors), rf(a.discoverCmd(), dimsTopology, nil),
		rf(a.riskCmd(), dimsAll, nil), rf(a.reportCmd(), dimsAll, nil), a.historyCmd(), selectable(a.trendCmd()), selectable(a.collectCmd()), selectable(a.watchCmd()),
		rf(a.capacityCmd(), dimsCapacity, nil), a.assetsCmd(),
		rf(a.findingsCmd("flap [选择器...]", "抖动", shortFlap, []string{"flap."}, "  swtele flap role=core"), dimsFlap, nil),
		rf(a.findingsCmd("health [选择器...]", "运行", shortHealth, []string{"health.", "stack.", "lag.", "routing.", "stp."}, "  swtele health --severity high"), dimsHealth, nil))
	a.addAtomicQueries(root)
	a.registerArchive(root)
	ncli.SetHelpProgram(root, a.commandPrefix()...)
	return root
}

func (a *app) cacheCommand(group cachecmd.Factory) *cobra.Command {
	parent := group(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		if a.batch != "" {
			return cachecmd.Scope{}, invalid("--batch 指定历史台账，环境缓存操作不能与其同时使用")
		}
		profile, members, err := bootstrap.CacheMembers(cmd.Context(), nboot.Env{Home: a.env.Home, Environ: a.env.Environ}, a.bootSettings(bootstrap.Settings{}))
		if err != nil {
			return cachecmd.Scope{}, err
		}
		if profile == nil {
			return cachecmd.Scope{}, invalid("请使用 --environment 指定设备环境")
		}
		sel, err := deviceSelector(cmd)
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
	opts = a.bootSettings(opts)
	opts.Logger = ncli.OperationLogger(ctx).With("module", bootstrap.App)
	r, err := bootstrap.LoadSettings(ctx, nboot.Env{Environ: a.env.Environ, Home: a.env.Home}, opts)
	if errors.Is(err, bootstrap.ErrNoDataDir) {
		return nil, invalid("无法确定数据目录，请设置 HOME 或 GATEWORK_HOME")
	}
	if err != nil {
		return nil, err
	}
	r.App.Now = a.env.Now
	a.res = r
	return r, nil
}

func publicError(err error) error {
	if err == nil {
		return nil
	}
	if _, labeled := term.IssueOf(err); labeled {
		return err
	}
	var code string
	_, committed := errors.AsType[*workflow.BatchCommittedError](err)
	switch {
	case errors.Is(err, operator.ErrDenied):
		code = "permission_denied"
	case committed:
		code = "batch_committed"
	case errors.Is(err, ledger.ErrRebuildRequired):
		code = "rebuild_required"
	case errors.Is(err, ledger.ErrNoBatch):
		code = "batch_unavailable"
	case errors.Is(err, ledger.ErrNoDevice):
		code = "device_unavailable"
	default:
		return err
	}
	return term.WithIssue(err, term.Issue{Code: code})
}

type readHintError struct {
	text  string
	cause error
}

func (e *readHintError) Error() string { return e.text }
func (e *readHintError) Unwrap() error { return e.cause }
func (a *app) readHint(ctx context.Context, output *term.CommandOutput, err error) error {
	if a.historicalQuery || !errors.Is(err, ledger.ErrNoBatch) || a.env.existingInventory || errors.Is(err, operator.ErrDenied) {
		return err
	}
	args := []string{"collect", "--all", "--dry-run"}
	message := "还没有台账批次，先预览采集范围。"
	if a.batch != "" {
		args = []string{"ledger", "list"}
		message = "未找到指定台账批次，先核对已有批次。"
	}
	if a.offline && a.batch == "" {
		args = []string{"snapshot", "list"}
		message = "暂无台账，先检查已有快照。"
	}
	if a.summary && a.batch == "" && !a.offline {
		// A pinned read never needs current inventory. Inspect it locally only
		// after proving there is no publication to show.
		local := *a
		local.offline, local.res = true, nil
		r, loadErr := local.openResources(ctx, bootstrap.Settings{ReadOnly: true, Query: true, ExistingInventory: true, NativeOnly: true})
		switch {
		case loadErr != nil:
			args = []string{"settings", "show"}
			message = "暂无台账，无法读取本地设备清单，请核对当前环境的清单配置。"
		case r.Inventory == nil || r.Inventory.Len() == 0:
			args = []string{"inventory", "list"}
			message = "暂无台账，当前环境的设备清单为空。请先核对清单并添加设备。"
		}
	}
	next := a.diagnosticCommand(nil, "", args...)
	// Never echo file names or credential paths into machine diagnostics.
	if a.config == "" && a.envFile == "" {
		output.SetReadHint(next)
	}
	return &readHintError{text: message + "\n下一步 " + next, cause: err}
}

// friendly translates the errors an operator can act on.
func friendly(err error) error {
	switch {
	case errors.Is(err, ledger.ErrNoBatch):
		return fmt.Errorf("还没有可用台账批次：%w", err)
	case errors.Is(err, ledger.ErrNoDevice):
		return fmt.Errorf("台账中找不到设备：%w", err)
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

func (a *app) bootSettings(opts bootstrap.Settings) bootstrap.Settings {
	opts.Parallel, opts.Path, opts.EnvFile = a.parallel, a.config, a.envFile
	opts.Environment, opts.Disabled = a.environment, a.noSettings
	opts.Offline = opts.Offline || a.offline
	opts.ExistingInventory = opts.ExistingInventory || a.env.existingInventory
	if bound := a.env.boundEnvironment; bound != nil {
		opts.BoundEnvironment, opts.Environment = true, *bound
	}
	return opts
}
