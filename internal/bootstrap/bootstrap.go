// Package bootstrap reads the configuration and wires the adapters into
// the workflow ports. It is the only package that knows concrete
// adapters.
package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/lifecycle"
	"github.com/gatework/netops/v2/notify"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/backup"
	"github.com/gatework/swtele/adapter/oui"
	"github.com/gatework/swtele/adapter/sightings"
	"github.com/gatework/swtele/adapter/snapshot"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
	"github.com/gatework/swtele/vendors"
)

// ErrNoDataDir reports a run without home directory or data_dir.
var ErrNoDataDir = errors.New("bootstrap: no data directory: set HOME or GATEWORK_HOME")

// App is the tool name for configuration and data paths.
const App = "swtele"

// Config describes the selected environment’s config/swtele.yml. Every field is optional.
type Config struct {
	Priority           string              `yaml:"priority,omitempty"`
	Alerts             AlertSettings       `yaml:"alerts,omitempty"`
	ObservationSources []ObservationSource `yaml:"observation_sources,omitempty"`
	ObservationSkew    time.Duration       `yaml:"observation_skew,omitempty"`
	HistoryRetention   history.Retention   `yaml:"history_retention,omitempty"`
	Environment        string              `yaml:"environment"`
	// DataDir preserves an explicitly configured ledger root.
	DataDir string `yaml:"data_dir"`
	// Timezone is the zone of device clocks that print no offset, as a
	// fixed offset in hours (default 8).
	Timezone *int `yaml:"timezone"`
	// Inventory is a netops inventory file naming devices by address.
	Inventory             string                    `yaml:"inventory"`
	InventorySyncInterval time.Duration             `yaml:"inventory_sync_interval,omitempty"`
	Netdisco              *inventory.NetdiscoConfig `yaml:"netdisco,omitempty"`
	// TrunkLimit is how many MACs a trunk port without neighbor may learn
	// before locate treats it as an uplink.
	TrunkLimit int `yaml:"trunk_limit"`
	// Policy is a netops assess policy file that enables, disables and
	// tunes risk rules.
	Policy string `yaml:"policy"`
	// HistoryDays is how long an endpoint unseen stays in the history
	// (default 90).
	HistoryDays int `yaml:"history_days"`
	// RetentionBatches is how many ledger batches to keep (default 30).
	RetentionBatches *int `yaml:"retention_batches"`
	// Configs is the optional backup directory for collectors without a native configuration read.
	Configs string `yaml:"configs"`
	// Online collection: SSH settings, concurrency, per-device timeout,
	// and whether to collect the decoded but not yet lab-verified extra
	// commands. Credentials come from NC_DEVICE_USERNAME/PASSWORD (or the
	// platform-specific NC_<PLATFORM>_* variables) in the environment’s private credential file.
	SSH           SSH    `yaml:"ssh"`
	Parallel      int    `yaml:"parallel,omitempty"`
	DeviceTimeout string `yaml:"device_timeout"`
	ExtraCommands bool   `yaml:"extra_commands"`
	// Lifecycle is a netops lifecycle policy file: target and minimum
	// releases, blocked releases, end-of-sale and end-of-support dates.
	Lifecycle string `yaml:"lifecycle"`
	// OUIFile is a local copy of the IEEE oui.txt registry, for endpoint
	// vendor names.
	OUIFile string `yaml:"oui_file"`
	// Webhook receives watch events at or above a severity.
	Webhook *Webhook `yaml:"webhook"`
	// Watch: the schedule (cron or @every) and the events file.
	Schedule   string `yaml:"schedule"`
	EventsFile string `yaml:"events_file"`
}

func (cfg Config) location() *time.Location {
	hours := 8
	if cfg.Timezone != nil {
		hours = *cfg.Timezone
	}
	return time.FixedZone(fmt.Sprintf("UTC%+d", hours), hours*3600)
}

// Webhook posts watch events as signed JSON.
type Webhook struct {
	URL string `yaml:"url"`
	// SecretEnv names the variable (in the private credential file or process)
	// holding the HMAC signing key; empty sends unsigned bodies.
	SecretEnv string `yaml:"secret_env"`
	// MinSeverity is the lowest severity posted (default medium).
	MinSeverity string `yaml:"min_severity"`
}

// Resources are the wired dependencies of one run.
type Resources struct {
	Priority      priority.Policy
	Alerts        AlertStore
	Logger        *slog.Logger
	boot          nboot.Env
	settings      Settings
	Environment   *nboot.Environment
	Inventory     *device.Inventory
	runtime       *collector
	credentials   credentialSource
	inventoryPath string
	yamlDevices   []device.Device
	Config        Config
	Path          string // the configuration file, "" when none
	App           *workflow.App
	Policy        assess.Policy
	databaseRoot  string
	Data          string
	// ConfigsDir is the configured backup directory, "" when none.
	ConfigsDir string
	// EventsFile receives watch events, "" when none.
	EventsFile string
	// Location is the operators' zone for displaying times.
	Location *time.Location
	// OUI maps "aa:bb:cc" to the organization, empty without oui_file.
	OUI map[string]string
	// Lifecycle is the software lifecycle policy, nil without one.
	Lifecycle *lifecycle.Policy
	// Routes deliver watch events: the events file and the webhook.
	Routes []event.Route
}

// Load reads the configuration and wires the workflow.
func Load(ctx context.Context, env nboot.Env, explicit string) (*Resources, error) {
	return LoadSettings(ctx, env, Settings{Path: explicit})
}

// Settings selects the configuration, network and optional historical input.
type Settings struct {
	Logger                     *slog.Logger
	Path, EnvFile, Environment string
	Disabled, Pinned, Offline  bool
	// BoundEnvironment selects the service environment, including standalone mode.
	BoundEnvironment  bool
	Kind              string // Collection scope: runtime, running-config or both (default).
	NativeOnly        bool   // Disable all external observation sources for this invocation.
	ExistingInventory bool
	// Query delays credentials until a device actually needs a connection.
	ReadOnly bool
	Query    bool
	Parallel int
}

// Narrow scopes use native evidence only. A producer or an external
// configuration directory could introduce data outside the requested scope.
func collectionSettings(ctx context.Context, env nboot.Env, opts *Settings, doc nboot.SettingsFile) (Config, *nboot.Environment, error) {
	cfg, profile, err := resolveSettings(ctx, env, *opts, doc)
	if err != nil {
		return Config{}, nil, err
	}
	switch opts.Kind {
	case "", "both":
	case "runtime", "running-config":
		opts.NativeOnly = true
		cfg.Configs = ""
	default:
		return Config{}, nil, errors.New("invalid collection kind")
	}
	return cfg, profile, nil
}

// LoadSettings wires resources with optional settings discovery.
func LoadSettings(ctx context.Context, env nboot.Env, opts Settings) (*Resources, error) {
	env.App = App
	document, err := opts.readSettings(ctx, env)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
	}
	cfg, profile, err := collectionSettings(ctx, env, &opts, document)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
	}
	path := document.Path
	base := filepath.Dir(path)
	resolve := func(p string) string {
		return nboot.ResolvePath(p, base, env.Home)
	}
	data := dataDirectory(env, cfg, profile, base)
	if data == "" {
		// Without a home directory the data area would be the working
		// directory; refuse rather than scatter batches there.
		return nil, ErrNoDataDir
	}

	r := &Resources{Logger: opts.Logger, boot: env, settings: opts, Environment: profile, Config: cfg, Path: path, Data: data, ConfigsDir: resolve(cfg.Configs), EventsFile: resolve(cfg.EventsFile),
		Location: cfg.location()}
	if err := r.prepareStore(ctx, resolve(cfg.Priority), opts.ReadOnly); err != nil {
		return nil, err
	}
	credentials := r.roundCredentials(ctx)
	r.credentials = credentials
	if !opts.Pinned && (cfg.Inventory != "" || cfg.Netdisco != nil || profile == nil) {
		if err := wireInventory(ctx, r, resolve(cfg.Inventory), credentials, opts.Offline, opts.ReadOnly); err != nil {
			return nil, err
		}
	}
	if cfg.Policy != "" && !opts.Pinned {
		if r.Policy, err = loadPolicy(ctx, resolve(cfg.Policy)); err != nil {
			return nil, err
		}
	}
	r.App.PublishedLifecycle = []byte{}
	if cfg.Lifecycle != "" && !opts.Pinned {
		if r.Lifecycle, err = loadLifecycle(ctx, resolve(cfg.Lifecycle)); err != nil {
			return nil, err
		}
		r.App.PublishedLifecycle, err = r.Lifecycle.Encode()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
		}
	}
	if !opts.Query && !opts.Pinned && !opts.Offline && !opts.ReadOnly {
		effective, err := credentials()
		if err != nil {
			return nil, err
		}
		if r.Routes, err = routes(cfg, r.EventsFile, effective); err != nil {
			return nil, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
		}
	}
	if cfg.OUIFile != "" {
		if r.OUI, err = oui.ReadFile(resolve(cfg.OUIFile)); err != nil {
			return nil, fmt.Errorf("%w: oui_file: %w", nboot.ErrConfig, err)
		}
	}
	if err := r.configureArchive(opts.ReadOnly); err != nil {
		return nil, err
	}
	return r, nil
}

// CollectionConfigDir selects an overlay only for legacy collectors. The
// native collector proves or fails its own configuration read for every target.
func (r *Resources) CollectionConfigDir(override string) string {
	if _, native := r.App.Collector.(*collector); native || r.App.Collector == nil {
		return ""
	}
	return cmp.Or(override, r.ConfigsDir)
}

// Credentials are memoized only for the duration of one collection.
func (r *Resources) roundCredentials(ctx context.Context) credentialSource {
	env, opts, profile, path := r.boot, r.settings, r.Environment, r.Path
	envFile := opts.EnvFile
	if profile != nil {
		envFile = cmp.Or(envFile, profile.EnvFile)
	}
	return sync.OnceValues(func() (map[string]string, error) {
		values, err := env.LoadCredentials(ctx, path, envFile, env.SkipCredentialDiscovery(opts.Disabled))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
		}
		return values, nil
	})
}

func (r *Resources) prepareStore(ctx context.Context, priorityPath string, readOnly bool) error {
	if err := r.bindStorePaths(); err != nil {
		return err
	}
	if err := r.loadPriority(ctx, priorityPath); err != nil {
		return fmt.Errorf("%w: %w", nboot.ErrConfig, err)
	}
	if err := r.openApp(ctx, readOnly); err != nil {
		return err
	}
	r.Alerts = r.alertStore()
	return nil
}

// FastDimensions identifies short-lived measurements independently of the
// environment's reuse policy. Standalone watch needs the same classification.
func FastDimensions() []evidence.Dimension {
	return []evidence.Dimension{
		swtele.DimCPU, swtele.DimMemory, swtele.DimRates, swtele.DimMAC, swtele.DimARP, swtele.DimAccessSessions,
	}
}

func (r *Resources) openApp(ctx context.Context, readOnly bool) error {
	var err error
	r.databaseRoot, err = r.resolveDatabase(ctx)
	if err != nil {
		return err
	}
	r.App, err = r.newApp(ctx, readOnly)
	if err == nil && r.Environment != nil && r.Environment.Paths.Dir != "" {
		fast := r.Environment.FastAge()
		dims := FastDimensions()
		r.App.DimensionTTL = make(map[evidence.Dimension]time.Duration, len(dims))
		for _, dim := range dims {
			r.App.DimensionTTL[dim] = fast
		}
	}
	if err == nil && !readOnly {
		r.App.PruneFiles = r.prunePublishedFiles
	}
	return err
}

func dataDirectory(env nboot.Env, cfg Config, profile *nboot.Environment, base string) string {
	name := ""
	if profile != nil {
		name = profile.Name
	}
	if env.Managed() {
		return env.Paths(name).Collections()
	}
	if cfg.DataDir != "" {
		custom := env
		custom.Environ = map[string]string{"GATEWORK_DATA_HOME": nboot.ResolvePath(cfg.DataDir, base, env.Home)}
		if profile != nil {
			return custom.EnvironmentDir(name)
		}
		return custom.DataRoot()
	}
	return env.ToolDir(name)
}

// SupportsTelemetry reports whether a configured device has a telemetry decoder.
func SupportsTelemetry(d device.Device) bool {
	_, ok := vendors.Resolve(d.Platform, capture.Capture{})
	return ok
}

// CacheEnvironment reads the selected environment without initializing ledgers, routes or credentials.
func CacheEnvironment(ctx context.Context, env nboot.Env, opts Settings) (*nboot.Environment, error) {
	env.App = App
	doc, err := opts.readSettings(ctx, env)
	if err != nil {
		return nil, err
	}
	_, profile, err := resolveSettings(ctx, env, opts, doc)
	return profile, err
}

const defaultParallel = 16

func resolveSettings(ctx context.Context, env nboot.Env, opts Settings, document nboot.SettingsFile) (Config, *nboot.Environment, error) {
	path := document.Path
	var cfg Config
	if path != "" {
		if err := nboot.DecodeYAML(document.Body, &cfg); err != nil {
			return Config{}, nil, fmt.Errorf("bootstrap: %s: %w", path, err)
		}
	}
	if env.Managed() {
		if err := checkManagedSettings(env, cfg, path); err != nil {
			return Config{}, nil, err
		}
		cfg.SSH.KnownHosts = nboot.ResolvePath(cfg.SSH.KnownHosts, filepath.Dir(path), env.Home)
	}
	var profile *nboot.Environment
	if !opts.BoundEnvironment || opts.Environment != "" {
		var err error
		profile, err = env.ReadEnvironment(ctx, opts.Environment, cfg.Environment)
		if err != nil {
			return Config{}, nil, err
		}
	}
	if profile != nil {
		cfg.Inventory = profile.Inventory
		ssh := profile.SSH
		cfg.SSH = SSH{Port: ssh.Port, KnownHosts: ssh.KnownHosts, HostKeyPolicy: ssh.HostKeyPolicy,
			Jump: ssh.Jump, Legacy: ssh.Legacy, ConnectRetries: ssh.ConnectRetries}
		if ssh.LoginTimeout > 0 {
			cfg.SSH.LoginTimeout = ssh.LoginTimeout.String()
		}
		if ssh.CommandTimeout > 0 {
			cfg.SSH.CommandTimeout = ssh.CommandTimeout.String()
		}
	}
	configured := cfg.Parallel
	cfg.Parallel = cmp.Or(opts.Parallel, configured, defaultParallel)
	if profile != nil && profile.Paths.Dir != "" {
		profile = profile.WithModuleParallel("swtele", configured)
		policy, err := profile.ResolveCollection("swtele", opts.Parallel)
		if err != nil {
			return Config{}, nil, err
		}
		configured = policy.ModuleParallel
		cfg.Parallel = policy.Parallel
		cfg.DeviceTimeout = policy.DeviceTimeout.String()
	}
	if err := validateSettings(&cfg); err != nil {
		return Config{}, nil, fmt.Errorf("bootstrap: %s: %w", path, err)
	}
	cfg.Parallel = operator.LimitParallel(ctx, cfg.Parallel, configured)
	knownHosts, err := env.ManagedKnownHosts(cfg.SSH.KnownHosts)
	if err != nil {
		return Config{}, nil, err
	}
	cfg.SSH.KnownHosts = knownHosts
	for i := range cfg.ObservationSources {
		src := &cfg.ObservationSources[i]
		src.Path = nboot.ResolvePath(src.Path, filepath.Dir(path), env.Home)
		src.Settings = nboot.ResolvePath(src.Settings, filepath.Dir(path), env.Home)
		src.Executable = nboot.ResolvePath(src.Executable, filepath.Dir(path), env.Home)
	}
	return cfg, profile, nil
}

func (r *Resources) newApp(ctx context.Context, readOnly bool) (*workflow.App, error) {
	cfg := r.Config
	st, err := r.collections().Open(ctx, readOnly)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	data := r.Data
	if r.boot.Managed() {
		data = r.paths().Observations()
	}
	var hist *sightings.Store
	if readOnly {
		hist, err = sightings.OpenReadOnly(data)
	} else {
		hist, err = sightings.Open(data)
	}
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	keep := cfg.retention().EndpointDays
	app := &workflow.App{
		Ledgers: st, StageInputs: func(ctx context.Context) (workflow.InputStage, error) { return st.StageInputs(ctx) }, History: hist, Keep: time.Duration(keep) * 24 * time.Hour, Retain: 30,
		Dimensions: func(platform string) []evidence.Dimension {
			return vendors.ProfileDimensions(platform, cfg.ExtraCommands)
		},
		Decoder:    decoder{loc: cfg.location()},
		OpenSource: Source,
	}
	if cfg.RetentionBatches != nil {
		app.Retain = *cfg.RetentionBatches
	}
	return app, nil
}

// wireInventory names imported devices and enables online collection.
func wireInventory(ctx context.Context, r *Resources, inventoryPath string, credentials credentialSource, offline, readOnly bool) error {
	inv, err := r.effectiveInventory(ctx, inventoryPath)
	if err != nil {
		return fmt.Errorf("%w: %w", nboot.ErrConfig, err)
	}
	r.Inventory, r.App.Inventory = inv, inv
	r.runtime, r.App.Collector, r.App.Refresher = nil, nil, nil
	if inv.Len() == 0 {
		return nil
	}
	c, err := newCollector(r.Config, credentials, inv, r.Data, r.configurationArchive(), r.runtimeCache(), readOnly || offline)
	if err != nil {
		return err
	}
	c.kind, c.environment = r.settings.Kind, r.Environment
	r.runtime = c
	if !offline && !readOnly {
		r.App.Collector, r.App.Refresher = c, c
	}
	return nil
}

func loadPolicy(ctx context.Context, path string) (assess.Policy, error) {
	body, _, err := nboot.ReadFile(ctx, path, false)
	if err != nil {
		return assess.Policy{}, fmt.Errorf("%w: policy: %w", nboot.ErrConfig, err)
	}
	p, err := assess.DecodePolicy(body)
	if err != nil {
		return assess.Policy{}, fmt.Errorf("%w: policy: %w", nboot.ErrConfig, err)
	}
	return p, nil
}

// ErrWebhookSecret reports a webhook whose secret variable is unset.
var ErrWebhookSecret = errors.New("bootstrap: webhook secret variable is not set")

// routes wires the event sinks; nothing is sent until watch publishes.
func routes(cfg Config, eventsFile string, env map[string]string) ([]event.Route, error) {
	var out []event.Route
	if eventsFile != "" {
		f, err := notify.NewFile(eventsFile)
		if err != nil {
			return nil, fmt.Errorf("bootstrap: events: %w", err)
		}
		out = append(out, event.Route{Name: "file", Sink: f})
	}
	w := cfg.Webhook
	if w == nil || w.URL == "" {
		return out, nil
	}
	floor := assess.SeverityMedium
	if w.MinSeverity != "" {
		if err := floor.UnmarshalText([]byte(w.MinSeverity)); err != nil {
			return nil, fmt.Errorf("bootstrap: webhook min_severity: %w", err)
		}
	}
	o := notify.WebhookOptions{URL: w.URL}
	if w.SecretEnv != "" {
		if env[w.SecretEnv] == "" {
			return nil, fmt.Errorf("%w: %s", ErrWebhookSecret, w.SecretEnv)
		}
		o.Secret = secret.New(env[w.SecretEnv])
	}
	hook, err := notify.NewWebhook(o)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: webhook: %w", err)
	}
	return append(out, event.Route{Name: "webhook", Filter: event.Filter{MinSeverity: floor}, Sink: hook}), nil
}

func loadLifecycle(ctx context.Context, path string) (*lifecycle.Policy, error) {
	body, _, err := nboot.ReadFile(ctx, path, false)
	if err != nil {
		return nil, fmt.Errorf("%w: lifecycle: %w", nboot.ErrConfig, err)
	}
	p, err := lifecycle.Decode(body)
	if err != nil {
		return nil, fmt.Errorf("%w: lifecycle: %w", nboot.ErrConfig, err)
	}
	return &p, nil
}

// Source opens a snapshot directory.
func Source(dir string) (workflow.Source, error) {
	d, err := snapshot.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return d, nil
}

type decoder struct{ loc *time.Location }

func (d decoder) Decode(ctx context.Context, id device.Device, c capture.Capture) (*swtele.Device, error) {
	dev, err := vendors.Decode(ctx, id, c, vendors.Options{Location: d.loc})
	if errors.Is(err, vendors.ErrUnsupported) {
		return nil, fmt.Errorf("%w: %w", workflow.ErrUnsupported, err)
	}
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return dev, nil
}

func (d decoder) Overlay(ctx context.Context, dev *swtele.Device, text string, at time.Time) error {
	err := vendors.Overlay(ctx, dev, text, at)
	if errors.Is(err, vendors.ErrUnsupported) {
		return fmt.Errorf("%w: %w", workflow.ErrUnsupported, err)
	}
	if err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}
	return nil
}

// Configs opens a directory of configuration backups.
func Configs(ctx context.Context, dir string) (workflow.Configs, error) {
	b, err := backup.OpenContext(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return b, nil
}
