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
	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/recording"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/operator"
	"github.com/gatework/netops/ops"
	nsnap "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/snapshot"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// ErrNoCredentials reports collection without device credentials.
var ErrNoCredentials = errors.New("bootstrap: no device credentials")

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
	creds      credential.Provider
	inv        collectionInventory
	snapshots  ops.Snapshots
	raw        *nsnap.Store
	liveDialer func() (ops.Dialer, error)
	workers    int
	timeout    time.Duration
	extra      bool
	routePeers bool
}

var (
	_ workflow.Collector = (*collector)(nil)
	_ workflow.Refresher = (*collector)(nil)
)

// credentialSource loads the effective environment on the first lookup.
type credentialSource func() (map[string]string, error)

func (load credentialSource) Lookup(ctx context.Context, d device.Device) (credential.Credentials, error) {
	env, err := load()
	if err != nil {
		return credential.Credentials{}, failure.Wrap(failure.CodeNoCreds, "credentials", err)
	}
	return (credential.Env{Environ: env}).Lookup(ctx, d)
}

func newCollector(cfg Config, credentials credentialSource, devices *device.Inventory, data string, snapshots ops.Snapshots, readOnly bool) (*collector, error) {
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
	return &collector{creds: credentials, inv: collectible(devices), raw: raw, snapshots: snapshots, liveDialer: liveDialer, workers: or(cfg.Parallel, 16),
		timeout: duration(cfg.DeviceTimeout, 15*time.Minute), extra: cfg.ExtraCommands}, nil
}

// CanConnect is consulted by ops only for a device with stale evidence.
func (c *collector) CanConnect(ctx context.Context, d device.Device) bool {
	if allow := operator.DeviceAuthorization(ctx); allow != nil && !allow("swtele", d.Clone()) {
		return false
	}
	cr, err := c.creds.Lookup(ctx, d)
	return err == nil && cr.Valid()
}

// Open also guards live reads, which skip the auto policy's CanConnect check.
func (c *collector) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	if !c.CanConnect(ctx, d) {
		return credential.ErrNotFound, nil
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
	for _, h := range slices.Compact(requested) {
		d, ok := c.inv.ByAddr(h)
		if !ok || len(vendors.CommandsFor(d.Platform, dims, c.extra)) == 0 {
			missing = append(missing, h.String())
			continue
		}
		targets = append(targets, d)
	}
	if len(targets) == 0 {
		return workflow.CollectResult{Devices: len(missing), Failed: missing},
			fmt.Errorf("%w: none of the devices is in the inventory with a supported platform", ErrCollect)
	}
	res, err := c.collect(ctx, targets, dims, events)
	res.Devices += len(missing)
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

// collect retains the per-session capture before the real snapshot store
// merges it. Only accepted round inputs can enter a derived ledger.
func (c *collector) collect(ctx context.Context, targets []device.Device, dims []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	res := workflow.CollectResult{Devices: len(targets)}
	var ready []device.Device
	for _, d := range targets {
		if c.CanConnect(ctx, d) {
			ready = append(ready, d)
		} else {
			res.Failed = append(res.Failed, d.Mgmt.String())
			requested := dims
			if len(requested) == 0 {
				requested = c.Dimensions(d.Platform)
			}
			res.Receipts = append(res.Receipts, ops.Receipt(d, c, requested, capture.Capture{}, cache.SourceUnavailable, failure.New(failure.CodeNoCreds, "credentials")))
		}
	}
	if len(ready) == 0 {
		return res, ErrNoCredentials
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
			// The rolling cache was updated; the ledger has its own commit point.
			rc.Stored = false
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
