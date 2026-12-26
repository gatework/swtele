package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele"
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
	online := r.runtime
	if online == nil {
		return nil, nil, ErrCollect
	}
	// Match netops' default for an environment without an explicit runtime TTL.
	ttl := 24 * time.Hour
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
	if mode != cache.ModeOffline {
		req.Dialer = online
		if mode == cache.ModeLive && routeFamily != "" {
			req.Probes = routePeerProbes{Probes: probes, extra: online.extra}
		}
	}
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
			devs, fs, gaps := r.decodeRuntime(ctx, group, commands, peers, mode, now())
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

func (r *Resources) runtimeEligible(dims []evidence.Dimension, commands []string) func(context.Context, device.Device, capture.Capture) (map[evidence.Dimension]bool, error) {
	return func(ctx context.Context, id device.Device, c capture.Capture) (map[evidence.Dimension]bool, error) {
		dev, err := r.App.Decoder.Decode(ctx, id, queryCapture(c, commands))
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
func (r *Resources) decodeRuntime(ctx context.Context, group ops.Refreshed, commands, peers []string, mode cache.Mode, now time.Time) ([]*swtele.Device, []cache.Freshness, int) {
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
		if !c.Empty() {
			if len(peers) > 0 {
				optional := queryCapture(raw, peers).Outputs
				if len(optional) == 0 && mode != cache.ModeLive {
					optional = r.cachedRoutePeers(ctx, f.Device, peers)
				}
				c.Outputs = append(c.Outputs, optional...)
			}
			var err error
			dev, err = r.App.Decoder.Decode(ctx, f.Device, c)
			if err != nil {
				f.Failure = failure.Primary(err)
			}
		}
		accepted, complete := acceptRuntime(f, dev, mode, now)
		if !complete {
			incomplete++
		}
		if accepted {
			devices = append(devices, dev)
		}
	}
	return devices, group.Freshness, incomplete
}

// queryCapture keeps only the last reply of each command used by this query.
// An offline snapshot can also contain unrelated commands from another tool.
func queryCapture(c capture.Capture, commands []string) capture.Capture {
	selected := capture.Capture{Host: c.Host, Prompt: c.Prompt}
	for _, cmd := range commands {
		if o, ok := c.Output(cmd); ok {
			selected.Outputs = append(selected.Outputs, o)
		}
	}
	return selected
}

// acceptRuntime reconciles transport receipts with the vendor decoder. A
// successful shell command alone does not establish decoded coverage.
func acceptRuntime(f *cache.Freshness, dev *swtele.Device, mode cache.Mode, now time.Time) (bool, bool) {
	usable, complete, observed := false, true, false
	for i := range f.Receipt.Dimensions {
		dr := &f.Receipt.Dimensions[i]
		if dev != nil {
			dr.Status = dev.ObserveAcquisition(*dr)
		}
		usable = usable || dr.Status.Usable()
		if dr.Status.Usable() && !dr.ObservedAt.IsZero() && !dr.ObservedAt.After(now) && (mode != cache.ModeLive || dr.Source == cache.SourceCollected) {
			// One decoded dimension can be usable when another fails.
			observed = observed || dr.Status.Complete() || ((len(dr.Commands) > 1 || dr.Dimension == swtele.DimVersion) && slices.ContainsFunc(dr.Commands, func(c cache.CommandReceipt) bool {
				return (mode != cache.ModeLive || c.Source == cache.SourceCollected) && c.Failure == "" && !c.ObservedAt.IsZero() && !c.ObservedAt.After(now)
			}))
		}
		if !dr.Status.Complete() || dr.ObservedAt.IsZero() || dr.ObservedAt.After(now) {
			complete = false
			if !slices.Contains(f.Stale, dr.Dimension) {
				f.Stale = append(f.Stale, dr.Dimension)
			}
		}
	}
	// NetOps owns age, retry and evidence selection. In auto, a failed
	// attempt can coexist with a complete chosen capture. Keep both facts.
	accepted := dev != nil && usable && (mode == cache.ModeOffline || observed)
	if (!accepted || !complete) && f.Failure == "" {
		f.Failure = failure.CodeIncomplete
	}
	if f.Failure != "" {
		f.Refreshed = false
	}
	return accepted, accepted && complete && (mode != cache.ModeLive || f.Failure == "")
}

// runtimeCache is shared by explicit collection, on-demand reads and status.
// Fleet keys include the inventory identity, platform and view. Constructing
// it does not touch the filesystem, including on a first offline read.
func (r *Resources) runtimeCache() *snapshot.Fleet {
	root := r.Data
	if r.Environment != nil {
		root = r.Environment.CacheDir
	}
	return snapshot.NewFleet(root, r.Inventory)
}
