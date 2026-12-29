package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// RuntimeCoverageError counts selected devices with incomplete acquisition or decoding.
type RuntimeCoverageError struct {
	cause             error
	Incomplete, Total int
}

func (e *RuntimeCoverageError) Error() string {
	message := fmt.Sprintf("运行证据不足或采集失败：%d/%d 台设备", e.Incomplete, e.Total)
	if e.cause != nil {
		return e.cause.Error() + "\n" + message
	}
	return message
}

// Unwrap returns the operational error, if any, alongside the coverage count.
func (e *RuntimeCoverageError) Unwrap() error { return e.cause }

// ReadRuntime reads the requested dimensions of selected inventory members.
// A device failure is reported alongside the other devices' results.
func (r *Resources) ReadRuntime(ctx context.Context, targets []device.Device, wanted []evidence.Dimension, mode cache.Mode, now func() time.Time, routeFamily string) ([]*swtele.Device, []cache.Freshness, error) {
	if err := collection.ValidateTargets(ctx, targets); err != nil {
		return nil, nil, err
	}
	if mode == cache.ModeLive && len(targets) > workflow.MaxQueryRefresh {
		return nil, nil, workflow.ErrRefreshLimit
	}
	if r.runtime == nil {
		return nil, nil, ErrCollect
	}
	if mode != cache.ModeOffline {
		live, finish, err := r.runtime.begin(ctx)
		if err != nil {
			return nil, nil, err
		}
		defer finish()
		ctx = live
	}
	req, profile := r.runtimeRequest(mode, now, routeFamily)
	// NetOps accepts one dimension set per request. An all-dimensions query
	// must expand to the actual profile of each platform.
	groups := map[string][]device.Device{}
	for _, d := range targets {
		groups[d.Platform] = append(groups[d.Platform], d)
	}
	var devices []*swtele.Device
	var freshness []cache.Freshness
	var readErr error
	incomplete := 0
	for _, platform := range slices.Sorted(maps.Keys(groups)) {
		if ctx.Err() != nil {
			break
		}
		req.Devices = groups[platform]
		req.Dimensions = slices.DeleteFunc(profile.Dimensions(platform), func(dim evidence.Dimension) bool {
			return (len(wanted) > 0 && !slices.Contains(wanted, dim)) || (routeFamily != "" && slices.Contains(routePeerDimensions, dim))
		})
		if len(req.Dimensions) == 0 || routeFamily != "" && !slices.Contains(req.Dimensions, swtele.DimForwarding) {
			incomplete += len(req.Devices)
			for _, d := range req.Devices {
				rec := ops.Receipt(d, profile, wanted, capture.Capture{}, cache.SourceUnavailable, failure.New(failure.CodeUnsupported, "query"))
				freshness = append(freshness, cache.Freshness{Device: d, Receipt: &rec, Failure: rec.Failure})
			}
			continue
		}
		commands := profile.ProbeCommands(req.Devices[0], req.Dimensions)
		req.Eligible = r.runtimeEligible(req.Dimensions, commands)
		var peers []string
		if routeFamily != "" {
			peers = vendors.DecoderCommandsFor(platform, routePeerDimensions)
		}
		err := ops.Read(ctx, req, func(group ops.Refreshed) error {
			devs, fs, gaps, decodeErr := r.decodeRuntime(ctx, group, commands, peers, mode, now())
			readErr = errors.Join(readErr, decodeErr)
			incomplete += gaps
			devices = append(devices, devs...)
			freshness = append(freshness, fs...)
			return ctx.Err()
		})
		readErr = errors.Join(readErr, err)
		if ctx.Err() != nil {
			break
		}
	}
	slices.SortFunc(freshness, func(a, b cache.Freshness) int { return device.Compare(a.Device, b.Device) })
	if err := ctx.Err(); err != nil && !errors.Is(readErr, err) {
		readErr = errors.Join(readErr, err)
	}
	incomplete += len(targets) - len(freshness)
	if incomplete > 0 {
		readErr = &RuntimeCoverageError{Incomplete: incomplete, Total: len(targets), cause: readErr}
	}
	return devices, freshness, readErr
}

func (r *Resources) runtimeRequest(mode cache.Mode, now func() time.Time, routeFamily string) (ops.RefreshRequest, vendors.RuntimeProfile) {
	online := r.runtime
	// Match netops' default for an environment without an explicit runtime TTL.
	ttl := nboot.DefaultRuntimeTTL
	if r.Environment != nil {
		ttl = r.Environment.RuntimeTTL
	}
	probes := vendors.RuntimeProfile{Extra: online.extra, RouteFamily: routeFamily}
	profile := probes
	profile.Stored = mode != cache.ModeLive
	req := ops.RefreshRequest{
		Snapshots: online.snapshots, Probes: probes, ReadProbes: profile,
		Workers: online.workers, Timeout: online.timeout, Now: now,
		Policy: cache.Policy{Mode: mode, DefaultTTL: ttl},
	}
	if r.Environment != nil && r.Environment.Paths.Dir != "" {
		req.Policy.Backoff = r.Environment.RetryWindow()
		if r.App != nil {
			req.Policy.TTL = r.App.DimensionTTL
		}
	}
	if mode != cache.ModeOffline {
		req.Dialer = online
		if mode == cache.ModeLive && routeFamily != "" {
			req.Probes = routePeerProbes{Probes: probes, extra: online.extra}
		}
	}
	return req, profile
}

// A legacy capture may omit its inventory key. An explicit key belongs to
// one logical view, even when another view uses the same management address.
func runtimeConflict(id device.Device, c capture.Capture) bool {
	return c.Host.Unmap() != id.Mgmt.Unmap() || c.DeviceKey != "" && c.DeviceKey != swtele.ObservationKey(id) || ledger.CaptureConflict(c)
}

func (r *Resources) runtimeEligible(dims []evidence.Dimension, commands []string) func(context.Context, device.Device, capture.Capture) (map[evidence.Dimension]bool, error) {
	return func(ctx context.Context, id device.Device, c capture.Capture) (map[evidence.Dimension]bool, error) {
		selected := queryCapture(c, commands)
		if runtimeConflict(id, selected) {
			return nil, failure.New(failure.CodeDrifted, "runtime identity")
		}
		dev, err := r.App.Decoder.Decode(ctx, id, selected)
		if err != nil {
			return nil, err
		}
		eligible := make(map[evidence.Dimension]bool, len(dims))
		for _, dim := range dims {
			eligible[dim] = dev.Coverage.Complete(dim)
		}
		return eligible, nil
	}
}

// A read group includes receipts for failures with no capture. Join by
// management address, never by position in the two result slices.
func (r *Resources) decodeRuntime(ctx context.Context, group ops.Refreshed, commands, peers []string, mode cache.Mode, now time.Time) ([]*swtele.Device, []cache.Freshness, int, error) {
	var readErr error
	byHost := make(map[netip.Addr]capture.Capture, len(group.Captures))
	for _, c := range group.Captures {
		byHost[c.Host] = c
	}
	var devices []*swtele.Device
	incomplete := 0
	for i := range group.Freshness {
		f := &group.Freshness[i]
		raw := byHost[f.Device.Mgmt]
		c := queryCapture(raw, commands)
		var dev *swtele.Device
		var peerErr error
		if !c.Empty() {
			if len(peers) > 0 {
				optional := queryCapture(raw, peers).Outputs
				if len(optional) == 0 && mode != cache.ModeLive {
					optional, peerErr = r.cachedRoutePeers(ctx, f.Device, peers)
					readErr = errors.Join(readErr, peerErr)
				}
				c.Outputs = append(c.Outputs, optional...)
			}
			if runtimeConflict(f.Device, c) {
				f.Failure, f.Refreshed = failure.CodeDrifted, false
				incomplete++
				continue
			}
			var err error
			dev, err = r.App.Decoder.Decode(ctx, f.Device, c)
			if err != nil {
				f.Failure = failure.Primary(err)
			}
		}
		accepted, complete := workflow.AcceptRuntime(f, dev, mode, now)
		if peerErr != nil {
			f.Failure, f.Refreshed = failure.Primary(peerErr), false
		}
		if !complete || peerErr != nil {
			incomplete++
		}
		if accepted {
			devices = append(devices, dev)
		}
	}
	return devices, group.Freshness, incomplete, readErr
}

// queryCapture keeps only the last reply of each command used by this query.
// An offline snapshot can also contain unrelated commands from another tool.
func queryCapture(c capture.Capture, commands []string) capture.Capture {
	selected := capture.Capture{Host: c.Host, DeviceKey: c.DeviceKey, Prompt: c.Prompt}
	for _, cmd := range commands {
		if o, ok := c.Output(cmd); ok {
			selected.Outputs = append(selected.Outputs, o)
		}
	}
	return selected
}

// runtimeCache is shared by explicit collection, on-demand reads and status.
// Fleet keys include the inventory identity, platform and view. Constructing
// it does not touch the filesystem, including on a first offline read.
func (r *Resources) runtimeCache() *snapshot.Fleet {
	root := r.Data
	if r.boot.Managed() {
		root = r.paths().Cache()
	}
	if r.Environment != nil {
		root = r.Environment.CacheDir
	}
	return snapshot.NewFleet(root, r.Inventory)
}
