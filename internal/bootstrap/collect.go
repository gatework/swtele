package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"time"

	ncbootstrap "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/transport/ssh"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	nsnap "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele/adapter/snapshot"
	"github.com/gatework/swtele/internal/workflow"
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
	inv        []device.Device
	snapshots  ops.Snapshots
	raw        *nsnap.Store
	liveDialer func() (ops.Dialer, error)
	workers    int
	timeout    time.Duration
	extra      bool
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

func newCollector(cfg Config, credentials credentialSource, devices []device.Device, data string, snapshots ops.Snapshots) (*collector, error) {
	raw, err := nsnap.Open(filepath.Join(data, "raw"))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCollect, err)
	}
	// Publication owns raw, the replay input of the committed ledger. A
	// failed publication must never replace it with a rolling snapshot.
	if snapshots == nil {
		snapshots, err = nsnap.Open(filepath.Join(data, "runtime"))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCollect, err)
		}
	}
	liveDialer := sync.OnceValues(func() (ops.Dialer, error) {
		env, err := credentials()
		if err != nil {
			return nil, err
		}
		d, err := ncbootstrap.SSH(ssh.Options{KnownHosts: cfg.SSH.KnownHosts, HostKeys: ssh.Policy(cfg.SSH.HostKeyPolicy), Jump: cfg.SSH.Jump, Legacy: cfg.SSH.Legacy, Timeout: duration(cfg.SSH.LoginTimeout, 30*time.Second)}, cfg.SSH.ConnectRetries, connector.Options{Credentials: credentials,
			Port: cfg.SSH.Port, Timeout: duration(cfg.SSH.CommandTimeout, 5*time.Minute),
		}, env)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCollect, err)
		}
		return d.Port(), nil
	})
	return &collector{creds: credentials, inv: devices, raw: raw, snapshots: snapshots, liveDialer: liveDialer, workers: or(cfg.Workers, 16),
		timeout: duration(cfg.DeviceTimeout, 15*time.Minute), extra: cfg.ExtraCommands}, nil
}

// CanConnect is consulted by ops only for a device with stale evidence.
func (c *collector) CanConnect(ctx context.Context, d device.Device) bool {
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
	return dialer.Open(ctx, d, fn)
}

// ProbeCommands returns the platform profile in device command order.
func (c *collector) ProbeCommands(d device.Device, dims []evidence.Dimension) []string {
	return vendors.CommandsFor(d.Platform, dims, c.extra)
}

func (c *collector) Collect(ctx context.Context, selectors []string) (workflow.CollectResult, error) {
	targets, err := c.targets(selectors)
	if err != nil {
		return workflow.CollectResult{}, err
	}
	return c.collect(ctx, targets, nil)
}

// Refresh collects, from hosts, the profile commands feeding dims only;
// each returned capture contains only replies from this invocation.
// Hosts the inventory does not name cannot be dialed and are reported
// failed.
func (c *collector) Refresh(ctx context.Context, hosts []netip.Addr, dims []evidence.Dimension) (workflow.CollectResult, error) {
	want := map[netip.Addr]bool{}
	for _, h := range hosts {
		want[h] = true
	}
	var targets []device.Device
	for _, d := range c.inv {
		if want[d.Mgmt] && len(vendors.CommandsFor(d.Platform, dims, c.extra)) > 0 {
			targets = append(targets, d)
			delete(want, d.Mgmt)
		}
	}
	var missing []string
	for h := range want {
		missing = append(missing, h.String())
	}
	if len(targets) == 0 {
		return workflow.CollectResult{Devices: len(hosts), Failed: missing},
			fmt.Errorf("%w: none of the devices is in the inventory with a supported platform", ErrCollect)
	}
	res, err := c.collect(ctx, targets, dims)
	res.Devices += len(missing)
	res.Failed = append(res.Failed, missing...)
	return res, err
}

func (c *collector) Dimensions(platform string) []evidence.Dimension {
	return vendors.ProfileDimensions(platform, c.extra)
}

func (c *collector) Source() workflow.Source {
	return snapshot.Cached(c.raw)
}

// RawSource opens the live capture cache used to replay online batches.
func RawSource(dir string) (workflow.Source, error) {
	raw, err := nsnap.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return snapshot.Cached(raw), nil
}

// collect retains the per-session capture before the real snapshot store
// merges it. Only accepted round inputs can enter a derived ledger.
func (c *collector) collect(ctx context.Context, targets []device.Device, dims []evidence.Dimension) (workflow.CollectResult, error) {
	res := workflow.CollectResult{Devices: len(targets)}
	var ready []device.Device
	for _, d := range targets {
		if c.CanConnect(ctx, d) {
			ready = append(ready, d)
		} else {
			res.Failed = append(res.Failed, d.Mgmt.String())
		}
	}
	if len(ready) == 0 {
		return res, ErrNoCredentials
	}
	var mu sync.Mutex
	current := make(map[netip.Addr]capture.Capture, len(ready))
	rep, err := ops.Collect(ctx, ops.CollectRequest{
		Devices: ready, Dimensions: dims, Probes: c, Dialer: c,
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
		if r.State == batch.StateSucceeded && answered(fresh, c.ProbeCommands(r.Device, dims)) {
			res.Collected++
			res.Captures = append(res.Captures, fresh)
		} else {
			res.Failed = append(res.Failed, r.Device.Mgmt.String())
		}
	}
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrCollect, err)
	}
	return res, nil
}

// answered requires a result for every attempted command. A session may
// report explicit command failures alongside usable answers.
func answered(c capture.Capture, commands []string) bool {
	usable := false
	for _, command := range commands {
		o, ok := c.Output(command)
		if !ok {
			return false
		}
		usable = usable || o.OK()
	}
	return usable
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

// targets returns the inventory devices of a supported platform matching
// the selectors (all when none).
func (c *collector) targets(selectors []string) ([]device.Device, error) {
	inv, _ := device.New(c.inv)
	all := inv.All()
	if len(selectors) > 0 {
		sel, err := device.ParseSelector(selectors...)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCollect, err)
		}
		all = inv.Select(sel)
	}
	var out []device.Device
	for _, d := range all {
		if len(vendors.Profile(d.Platform, false)) > 0 {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no device of a supported platform in the inventory matches", ErrCollect)
	}
	return out, nil
}
