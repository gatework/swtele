package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/transport"
	"github.com/gatework/net-connector/transport/ssh"
	ncvendors "github.com/gatework/net-connector/vendors"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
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
	inv        []device.Device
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

// newCollector wires online collection of devices.
func newCollector(cfg Config, env map[string]string, devices []device.Device, data string) (*collector, error) {
	rawDir := filepath.Join(data, "raw")
	raw, err := nsnap.Open(rawDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCollect, err)
	}
	creds := credential.Env{Environ: env}
	sshDialer, err := ssh.New(ssh.Options{
		KnownHosts: cfg.SSH.KnownHosts, HostKeys: ssh.Policy(or(cfg.SSH.HostKeyPolicy, string(ssh.Strict))),
		Jump: cfg.SSH.Jump, Legacy: cfg.SSH.Legacy, Timeout: duration(cfg.SSH.LoginTimeout, 30*time.Second),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: ssh: %w", ErrCollect, err)
	}
	liveDialer := func() (ops.Dialer, error) {
		d, err := connector.NewDialerFromEnv(connector.Options{
			Registry: ncvendors.Builtin(), Credentials: creds,
			Transport: transport.Retrying{Dialer: sshDialer, Retries: cfg.SSH.ConnectRetries},
			Port:      cfg.SSH.Port, Timeout: duration(cfg.SSH.CommandTimeout, 5*time.Minute),
		}, env)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCollect, err)
		}
		return d.Port(), nil
	}
	return &collector{creds: creds, inv: devices, raw: raw, liveDialer: liveDialer, workers: or(cfg.Workers, 16),
		timeout: duration(cfg.DeviceTimeout, 15*time.Minute), extra: cfg.ExtraCommands}, nil
}

func (c *collector) Collect(ctx context.Context, selection device.Selector, parent *ledger.Ledger, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	targets, err := c.Targets(selection, parent)
	if err != nil {
		return workflow.CollectResult{}, err
	}
	if len(targets) == 0 {
		return workflow.CollectResult{}, workflow.ErrNoCaptures
	}
	return c.collect(ctx, targets, nil, events)
}

// Targets returns the inventory devices of a supported platform matching
// the selectors (all when none).
func (c *collector) Targets(selection device.Selector, parent *ledger.Ledger) ([]device.Device, error) {
	inv, _ := device.New(c.inv)
	var out []device.Device
	for _, d := range inv.All() {
		if !selection.MayMatchAddress(d.Mgmt) || len(vendors.Profile(d.Platform, false)) == 0 {
			continue
		}
		var old *swtele.Device
		if parent != nil {
			old = parent.AddressOwner(d.Mgmt)
		}
		if old.Matches(selection, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

// Refresh collects, from hosts, the profile commands feeding dims only;
// each returned capture contains only replies from this invocation.
// Hosts the inventory does not name cannot be dialed and are reported
// failed.
func (c *collector) Refresh(ctx context.Context, hosts []netip.Addr, dims []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	want := map[netip.Addr]bool{}
	for _, h := range hosts {
		want[h] = true
	}
	inv, _ := device.New(c.inv)
	var targets []device.Device
	for _, d := range inv.All() {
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
	res, err := c.collect(ctx, targets, dims, events)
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

// roundSnapshots records netops attempt status in the raw store. The ledger
// publisher writes the accepted capture after verifying its parent batch.
type roundSnapshots struct{ *nsnap.Store }

func (roundSnapshots) Merge(_ context.Context, fresh capture.Capture) (capture.Capture, error) {
	return fresh, nil
}

// Raw inputs are committed by the ledger publisher. An attempted transfer must
// not claim persistence before that atomic publication succeeds.
func (s roundSnapshots) SetStatus(ctx context.Context, h netip.Addr, st cache.Status) error {
	if st.Receipt != nil {
		receipt := *st.Receipt
		receipt.Stored = false
		st.Receipt = &receipt
	}
	return s.Store.SetStatus(ctx, h, st)
}

// collect runs the selected probes and returns only successful sessions.
func (c *collector) collect(ctx context.Context, targets []device.Device, dims []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	// Refuse before dialing anything when a platform has no credentials:
	// every device would fail authentication, and be contacted for it.
	for _, d := range targets {
		if cr, err := c.creds.Lookup(ctx, d); err != nil || !cr.Valid() {
			return workflow.CollectResult{}, fmt.Errorf("%w: platform %s", ErrNoCredentials, d.Platform)
		}
	}
	dialer, err := c.liveDialer()
	if err != nil {
		return workflow.CollectResult{}, fmt.Errorf("%w: %w", ErrCollect, err)
	}
	if len(dims) == 0 {
		for _, d := range targets {
			dims = append(dims, c.Dimensions(d.Platform)...)
		}
		slices.Sort(dims)
		dims = slices.Compact(dims)
	}
	probes := ops.ProbeCommands(func(d device.Device, dim evidence.Dimension) []string {
		return vendors.CommandsFor(d.Platform, []evidence.Dimension{dim}, c.extra)
	})
	var updates batch.Events[capture.Capture]
	if events.Targets != nil {
		events.Targets(len(targets))
	}
	if events.Started != nil {
		updates.Started = func(d device.Device) { events.Started(d.Mgmt) }
	}
	if events.Finished != nil {
		updates.Finished = func(r batch.Result[capture.Capture]) { events.Finished(r.Device.Mgmt, r.State == batch.StateSucceeded) }
	}
	res := workflow.CollectResult{Devices: len(targets)}
	rep, err := ops.Collect(ctx, ops.CollectRequest{
		OnReceipt: func(rc cache.Receipt) { rc.Stored = false; res.Receipts = append(res.Receipts, rc) },
		Devices:   targets, Dimensions: dims, Probes: probes,
		Dialer: dialer, Snapshots: roundSnapshots{c.raw}, Workers: c.workers, Timeout: c.timeout, Events: updates,
	})
	for _, r := range rep.Results {
		if slices.ContainsFunc(r.Value.Outputs, capture.Output.OK) {
			res.Collected++
			res.Captures = append(res.Captures, r.Value)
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
