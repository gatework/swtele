package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	ncbootstrap "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/net-connector/transport/ssh"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/recording"

	"github.com/gatework/netops/v2/admission"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/snapshot"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// ErrNoCredentials reports collection without device credentials.
var ErrNoCredentials = failure.Wrap(failure.CodeNoCreds, "device credentials", credential.ErrNotFound)

// ErrCollect reports online collection that cannot start.
var ErrCollect = errors.New("bootstrap: online collection")

// SSH tunes the transport of online collection.
type SSH struct {
	KnownHosts     string `yaml:"known_hosts"`
	HostKeyPolicy  string `yaml:"host_key_policy"` // strict (default), accept-new, replace
	Jump           string `yaml:"jump"`
	Port           int    `yaml:"port"`
	Legacy         bool   `yaml:"legacy"`
	ConnectRetries int    `yaml:"connect_retries"`
	LoginTimeout   string `yaml:"login_timeout"`
	CommandTimeout string `yaml:"command_timeout"`
}

// collector collects the profile commands of each device into the raw
// snapshot store with netops ops.Collect over net-connector sessions.
type collector struct {
	environment    *nbootstrap.Environment
	kind           string
	creds          credential.Provider
	inv            collectionInventory
	snapshots      ops.Snapshots
	raw            *nsnap.Store
	configurations string
	liveDialer     func() (ops.Dialer, error)
	workers        int
	timeout        time.Duration
	extra          bool
	routePeers     bool
}

var (
	_ workflow.Collector = (*collector)(nil)
	_ workflow.Refresher = (*collector)(nil)
)

// credentialSource loads the effective environment on the first lookup.
type credentialSource func() (map[string]string, error)

func (load credentialSource) Lookup(ctx context.Context, d device.Device) (credential.Credentials, error) {
	if err := ctx.Err(); err != nil {
		return credential.Credentials{}, err
	}
	env, err := load()
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return credential.Credentials{}, err
		}
		return credential.Credentials{}, failure.Wrap(failure.CodeInvalid, "credential settings", err)
	}
	return (credential.Env{Environ: env}).Lookup(ctx, d)
}

func newCollector(cfg Config, credentials credentialSource, devices *device.Inventory, data, configurations string, snapshots ops.Snapshots, readOnly bool) (*collector, error) {
	var raw *nsnap.Store
	var err error
	if !readOnly {
		raw, err = nsnap.Open(filepath.Join(data, "raw"))
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCollect, err)
	}
	liveDialer := sync.OnceValues(func() (ops.Dialer, error) {
		env, err := credentials()
		if err != nil {
			return nil, err
		}
		registry, err := collectionDrivers()
		if err != nil {
			return nil, err
		}
		root := (nbootstrap.Env{Home: env["HOME"], Environ: env}).DataRoot()
		open, err := (recording.Target{Root: root}).Recorder(env)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCollect, err)
		}
		d, err := ncbootstrap.SSH(ssh.Options{KnownHosts: cfg.SSH.KnownHosts, HostKeys: ssh.Policy(cfg.SSH.HostKeyPolicy), Jump: cfg.SSH.Jump, Legacy: cfg.SSH.Legacy, Timeout: duration(cfg.SSH.LoginTimeout, 30*time.Second)}, cfg.SSH.ConnectRetries, connector.Options{Credentials: credentials, Registry: registry, Recorder: terminal.RecordWith(open),
			Port: cfg.SSH.Port, Timeout: duration(cfg.SSH.CommandTimeout, 5*time.Minute),
		}, env)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCollect, err)
		}
		return d.Port(), nil
	})
	return &collector{creds: credentials, inv: collectible(devices), raw: raw, configurations: configurations, snapshots: snapshots, liveDialer: liveDialer, workers: or(cfg.Parallel, defaultParallel),
		timeout: duration(cfg.DeviceTimeout, 15*time.Minute), extra: cfg.ExtraCommands}, nil
}

func authorizeDevice(ctx context.Context, d device.Device) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if allow := operator.DeviceAuthorization(ctx); allow != nil && !allow("swtele", d.Clone()) {
		return failure.Wrap(failure.CodeRejected, "device authorization", operator.ErrDenied).Because("outside_authorized_scope")
	}
	return nil
}

// CheckCredentials preserves authorization, cancellation and provider errors
// so an automatic refresh can distinguish refusal from absent credentials.
func (c *collector) CheckCredentials(ctx context.Context, d device.Device) error {
	if err := authorizeDevice(ctx, d); err != nil {
		return err
	}
	cr, err := c.creds.Lookup(ctx, d.Clone())
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if !cr.Valid() {
		return credential.ErrNotFound
	}
	return nil
}

// Keep the legacy diagnostic only when every selected member lacks credentials.
func credentialsError(errs []error) error {
	if len(errs) > 0 && !slices.ContainsFunc(errs, func(err error) bool { return failure.Primary(err) != failure.CodeNoCreds }) {
		return ErrNoCredentials
	}
	return errors.Join(errs...)
}

// Open also guards live reads, which skip automatic credential checks.
func (c *collector) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	if err := c.CheckCredentials(ctx, d); err != nil {
		return err, nil
	}
	dialer, err := c.liveDialer()
	if err != nil {
		return err, nil
	}
	d.Platform = strings.ToLower(strings.TrimSpace(d.Platform))
	return dialer.Open(ctx, d, fn)
}

// ProbeCommands returns the platform profile in device command order.
func (c *collector) ProbeCommands(d device.Device, dims []evidence.Dimension) []string {
	return vendors.CommandsFor(d.Platform, dims, c.extra)
}

func (c *collector) Collect(ctx context.Context, selection device.Selector, parent *ledger.Ledger, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	targets, err := c.Targets(selection, parent)
	if err != nil {
		return workflow.CollectResult{}, err
	}
	if len(targets) == 0 {
		return workflow.CollectResult{}, workflow.ErrNoCaptures
	}
	if err := collection.ValidateTargets(ctx, targets); err != nil {
		return workflow.CollectResult{}, err
	}
	ctx, finish, err := c.begin(ctx)
	if err != nil {
		return workflow.CollectResult{}, err
	}
	defer finish()
	if events.StartedAt.IsZero() {
		events.StartedAt = time.Now().UTC()
	}
	if events.Prepare != nil {
		if err := events.Prepare(ctx, targets); err != nil {
			return workflow.CollectResult{Devices: len(targets)}, err
		}
	}
	return c.full(ctx, targets, events)
}

// collectionInventory keeps an immutable iteration view for matching observed
// aliases. Exact refresh requests use the validated inventory's address index.
type collectionInventory struct {
	*device.Inventory
	all []device.Device
}

func collectible(inv *device.Inventory) collectionInventory {
	return collectionInventory{Inventory: inv, all: inv.All()}
}

// Targets returns the complete inventory membership matching
// the selectors (all when none).
func (c *collector) Targets(selection device.Selector, parent *ledger.Ledger) ([]device.Device, error) {
	var out []device.Device
	for _, d := range c.inv.all {
		if !selection.MayMatchAddress(d.Mgmt) {
			continue
		}
		var old *swtele.Device
		if parent != nil {
			old = parent.ByMgmt(d.Mgmt)
		}
		if old.Matches(selection, d) {
			out = append(out, d.Clone())
		}
	}
	return out, nil
}

// RefreshWidth keeps parent and fresh raw inputs bounded by the configured workers.
func (c *collector) RefreshWidth() int { return c.workers }

// Refresh collects, from hosts, the profile commands feeding dims only;
// each returned capture contains only replies from this invocation.
// Hosts the inventory does not name cannot be dialed and are reported
// failed.
func (c *collector) Refresh(ctx context.Context, hosts []netip.Addr, dims []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	requested := make([]netip.Addr, 0, len(hosts))
	for _, h := range hosts {
		requested = append(requested, h.Unmap())
	}
	slices.SortFunc(requested, netip.Addr.Compare)
	var targets []device.Device
	var missing []string
	var unavailable []cache.Receipt
	for _, h := range slices.Compact(requested) {
		d, ok := c.inv.ByAddr(h)
		if !ok || len(vendors.CommandsFor(d.Platform, dims, c.extra)) == 0 {
			missing = append(missing, h.String())
			if ok {
				rc := cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeUnsupported}
				for _, dim := range dims {
					rc.Dimensions = append(rc.Dimensions, cache.DimensionReceipt{Dimension: dim, Status: evidence.StatusUnsupported, Source: cache.SourceUnavailable})
				}
				unavailable = append(unavailable, rc)
			}
			continue
		}
		targets = append(targets, d)
	}
	if len(targets) == 0 {
		return workflow.CollectResult{Devices: len(missing), Failed: missing, Receipts: unavailable},
			fmt.Errorf("%w: none of the devices is in the inventory with a supported platform", ErrCollect)
	}
	ctx, finish, err := c.begin(ctx)
	if err != nil {
		return workflow.CollectResult{}, err
	}
	defer finish()
	res, err := c.collect(ctx, targets, dims, events)
	res.Devices += len(missing)
	res.Receipts = append(res.Receipts, unavailable...)
	res.Failed = append(res.Failed, missing...)
	return res, err
}

func (c *collector) Dimensions(platform string) []evidence.Dimension {
	return vendors.ProfileDimensions(platform, c.extra)
}

func (c *collector) Commands(d device.Device, dim evidence.Dimension) []string {
	return vendors.CommandsFor(d.Platform, []evidence.Dimension{dim}, c.extra)
}

func (c *collector) Source() workflow.Source {
	return snapshot.Cached(c.raw)
}

// A CLI collection owns its admission through publication. Direct collector
// and refresher calls still need a job when the host did not start one.
func (c *collector) begin(ctx context.Context) (context.Context, func(), error) {
	if active, ok := admission.Current(ctx); ok && active.Module == App && active.Publication == App {
		return ctx, func() {}, ctx.Err()
	}
	return nbootstrap.BeginCollection(ctx, c.environment, App, App, c.workers)
}

// collect retains the per-session capture before the real snapshot store
// merges it. Only accepted round inputs can enter a derived ledger.
func (c *collector) collect(ctx context.Context, targets []device.Device, dims []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	res := workflow.CollectResult{Devices: len(targets)}
	var ready []device.Device
	var blocked []error
	for _, d := range targets {
		if err := c.CheckCredentials(ctx, d); err == nil {
			ready = append(ready, d)
		} else {
			blocked = append(blocked, err)
			res.Failed = append(res.Failed, d.Mgmt.String())
			requested := dims
			if len(requested) == 0 {
				requested = c.Dimensions(d.Platform)
			}
			res.Receipts = append(res.Receipts, ops.Receipt(d, c, requested, capture.Capture{}, cache.SourceUnavailable, err))
		}
	}
	if len(ready) == 0 {
		return res, credentialsError(blocked)
	}
	if len(dims) == 0 {
		for _, d := range ready {
			dims = append(dims, c.Dimensions(d.Platform)...)
		}
		slices.Sort(dims)
		dims = slices.Compact(dims)
	}
	var mu sync.Mutex
	current := make(map[netip.Addr]capture.Capture, len(ready))
	var probes ops.Probes = c
	if c.routePeers {
		probes = routePeerProbes{Probes: c, extra: c.extra}
	}
	rep, err := ops.Collect(ctx, ops.CollectRequest{
		Devices: ready, Dimensions: dims, Probes: probes, Dialer: c, RequireIdentity: true, Events: collectionEvents(events, len(ready)),
		OnReceipt: func(rc cache.Receipt) {
			res.Receipts = append(res.Receipts, rc)
		},
		Snapshots: c.snapshots, Workers: c.workers, Timeout: c.timeout,
		OnCapture: func(_ context.Context, d device.Device, fresh capture.Capture) error {
			mu.Lock()
			current[d.Mgmt] = fresh
			mu.Unlock()
			return nil
		},
	})
	for _, r := range rep.Results {
		fresh := current[r.Device.Mgmt]
		if events.Observe != nil && !fresh.Empty() {
			if observeErr := events.Observe(fresh); observeErr != nil {
				return res, observeErr
			}
		}
		if slices.ContainsFunc(fresh.Outputs, capture.Output.OK) {
			res.Collected++
			res.Captures = append(res.Captures, fresh)
			if r.State != batch.StateSucceeded {
				res.Partial = append(res.Partial, r.Device.Mgmt.String())
			}
		} else {
			res.Failed = append(res.Failed, r.Device.Mgmt.String())
		}
	}
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrCollect, err)
	}
	return res, nil
}

func collectionEvents(events workflow.CollectionEvents, count int) batch.Events[capture.Capture] {
	var updates batch.Events[capture.Capture]
	if events.Targets != nil {
		events.Targets(count)
	}
	if events.Started != nil {
		updates.Started = func(d device.Device) { events.Started(d.Mgmt) }
	}
	if events.Finished != nil {
		updates.Finished = func(r batch.Result[capture.Capture]) { events.Finished(r.Device.Mgmt, r.State == batch.StateSucceeded) }
	}
	return updates
}

func or[T comparable](v, def T) T {
	var zero T
	if v == zero {
		return def
	}
	return v
}

func duration(s string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d
	}
	return def
}
