package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/vendors"
)

type nativeDevice struct {
	configRaw      capture.Capture
	profile        *platformPlan
	extra          []string
	backup         workflow.NativeBackup
	configCommands []cache.CommandReceipt
	reused         map[string]bool
	reuseOnly      bool
}

type nativeRound struct {
	*collector
	devices map[netip.Addr]*nativeDevice
	archive *nativeConfigArchive
	events  workflow.CollectionEvents
}

// ReusedCommands identifies verified runtime observations before the shared
// cache records this device's outcome. Configuration reads run separately.
func (r *nativeRound) ReusedCommands(d device.Device) (commands map[string]bool, noAttempt bool) {
	member := r.devices[d.Mgmt]
	return maps.Clone(member.reused), member.reuseOnly
}

func (r *nativeRound) ProbeCommands(d device.Device, dims []evidence.Dimension) []string {
	member := r.devices[d.Mgmt]
	p := member.profile
	if len(dims) == 1 && len(member.extra) == 0 {
		return p.byDim[dims[0]]
	}
	var out []string
	if len(dims) == 1 {
		out = slices.Clone(p.byDim[dims[0]])
	} else {
		for _, cmd := range p.runtime {
			if len(dims) == 0 || slices.ContainsFunc(p.feeds[cmd], func(dim evidence.Dimension) bool { return slices.Contains(dims, dim) }) {
				out = append(out, cmd)
			}
		}
	}
	for _, cmd := range member.extra {
		if len(dims) == 0 || slices.ContainsFunc(vendors.CommandDimensions(d.Platform, cmd), func(dim evidence.Dimension) bool { return slices.Contains(dims, dim) }) {
			out = append(out, cmd)
		}
	}
	return out
}

type nativeSession struct {
	ops.Session
	round       *nativeRound
	d           device.Device
	state       *nativeDevice
	available   map[string]capture.Output
	configText  string
	configRaw   capture.Capture
	unavailable error
	resume      *nativeContinuation
}

func (r *nativeRound) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	if err := authorizeDevice(ctx, d); err != nil {
		return err, nil
	}
	s := &nativeSession{round: r, d: d, state: r.devices[d.Mgmt]}
	if r.events.RoundInputs != nil {
		raw, commands, err := r.events.RoundInputs(ctx, d)
		if err != nil && ctx.Err() != nil {
			return ctx.Err(), nil
		}
		if err == nil {
			s.available = verifiedCommands(d, raw, commands, r.events.StartedAt, time.Now())
		}
	}
	if r.kind != "runtime" {
		s.prepareConfig(ctx)
	}
	if s.covered(ctx) {
		s.state.reuseOnly = true
		return fn(ctx, s), nil
	}
	var entered bool
	opErr, closeErr := r.collector.Open(ctx, d, func(ctx context.Context, live ops.Session) error {
		entered = true
		s.Session = live
		return fn(ctx, s)
	})
	if entered && s.resume != nil && ctx.Err() == nil {
		moreErr, moreClose := r.collector.Open(ctx, d, func(ctx context.Context, live ops.Session) error {
			s.Session = live
			return fn(ctx, s)
		})
		return errors.Join(opErr, moreErr), errors.Join(closeErr, moreClose)
	}
	if !entered && len(s.available) > 0 && ctx.Err() == nil {
		s.unavailable = opErr
		return errors.Join(opErr, fn(ctx, s)), closeErr
	}
	return opErr, closeErr
}

// Only a verified single-response configuration can be substituted by command.
// Multi-step procedures require the exact guarded exchange on one session.
func (s *nativeSession) covered(ctx context.Context) bool {
	commands := s.state.profile.runtime
	if len(missingCommands(commands, s.available)) != 0 {
		return false
	}
	if s.round.kind == "runtime" {
		return true
	}
	if s.configText == "" {
		return false
	}
	if s.round.kind == "running-config" {
		return true
	}
	extra, err := vendors.DependentCommands(ctx, s.d, s.configText, s.fromAvailable(commands), commands)
	return err == nil && len(missingCommands(extra, s.available)) == 0
}

func verifiedCommands(d device.Device, raw capture.Capture, commands []cache.CommandReceipt, start, end time.Time) map[string]capture.Output {
	if start.IsZero() || raw.Host != d.Mgmt || raw.DeviceKey != cache.DeviceKey(d, d.Labels["view"]) {
		return nil
	}
	proven := map[string]cache.CommandReceipt{}
	for _, cmd := range commands {
		if cmd.ObservedAt.Before(start) || cmd.ObservedAt.After(end) {
			continue
		}
		if prior, ok := proven[cmd.Command]; ok {
			if prior.ObservedAt.After(cmd.ObservedAt) {
				continue
			}
			if prior.ObservedAt.Equal(cmd.ObservedAt) && (prior.Digest != cmd.Digest || prior.Failure != cmd.Failure || prior.Identity != cmd.Identity || prior.CollectionID != cmd.CollectionID) {
				cmd.Failure = failure.CodeIncomplete
			}
		}
		proven[cmd.Command] = cmd
	}
	out := map[string]capture.Output{}
	seen := map[string]bool{}
	for _, o := range raw.Outputs {
		if seen[o.Command] {
			delete(out, o.Command)
			continue
		}
		seen[o.Command] = true
		cmd, ok := proven[o.Command]
		if ok && cmd.Failure == "" && (cmd.Source == cache.SourceCollected || cmd.Source == cache.SourceReused) && cmd.Digest.Valid() && o.OK() && o.RecordedAt.Equal(cmd.ObservedAt) && o.Digest() == cmd.Digest && matchesCollection(o, cmd) && !vendors.RejectedOutput(o) {
			out[o.Command] = o
		}
	}
	return out
}

type nativeContinuation struct {
	raw         capture.Capture
	pending     []string
	afterStatic bool
}

func matchesCollection(o capture.Output, cmd cache.CommandReceipt) bool {
	return o.Identity != cache.IdentityMismatch && o.CollectionID == cmd.CollectionID && o.Identity == cmd.Identity && (o.Identity == "" || o.Identity.Valid()) && (o.Identity != cache.IdentityMatched || o.CollectionID != "")
}

// RunPlan coordinates this device's static and dependent reads. The live
// session (if any) only receives each authorized physical stage.
func (r *nativeRound) RunPlan(ctx context.Context, session ops.Session, d device.Device, static []string) (capture.Capture, error) {
	s, ok := session.(*nativeSession)
	if !ok || s.round != r || s.state != r.devices[d.Mgmt] || s.state == nil || cache.DeviceKey(s.d, s.d.Labels["view"]) != cache.DeviceKey(d, d.Labels["view"]) || !slices.Equal(static, s.state.profile.runtime) {
		return capture.Capture{}, failure.New(failure.CodeProtocol, "collection plan")
	}
	if remaining := s.resume; remaining != nil {
		s.resume = nil
		more, err := s.collectCommands(ctx, remaining.pending)
		raw := appendCurrent(remaining.raw, more)
		if err != nil || !remaining.afterStatic {
			return raw, err
		}
		return s.collectDependent(ctx, raw)
	}
	var cfgErr error
	if r.kind != "runtime" {
		s.configText, cfgErr = s.configuration(ctx)
		s.state.backup.Failure = failure.Primary(cfgErr)
	}
	withDependent := r.kind == "" || r.kind == "both"
	raw, err := s.collectCommands(ctx, static)
	if err != nil {
		s.saveContinuation(raw, static, withDependent, err)
	} else if withDependent {
		raw, err = s.collectDependent(ctx, raw)
	}
	return raw, errors.Join(err, cfgErr)
}

func (s *nativeSession) collectDependent(ctx context.Context, raw capture.Capture) (capture.Capture, error) {
	extra, err := vendors.DependentCommands(ctx, s.d, s.configText, raw, s.state.profile.runtime)
	if err != nil || len(extra) == 0 {
		return raw, err
	}
	s.state.extra = extra
	part, err := s.collectCommands(ctx, extra)
	out := appendCurrent(raw, part)
	if err != nil {
		s.saveContinuation(out, extra, false, err)
	}
	return out, err
}

func appendCurrent(raw, more capture.Capture) capture.Capture {
	raw.Outputs = append(raw.Outputs, more.Outputs...)
	if more.Prompt != "" {
		raw.Prompt = more.Prompt
	}
	return raw
}

// A broken terminal cannot safely run another command. Preserve every actual
// attempt, and allow the dialer to continue only the unattempted reads once.
func (s *nativeSession) saveContinuation(raw capture.Capture, plan []string, afterStatic bool, err error) {
	code := failure.Primary(err)
	if code != failure.CodeTimeout && code != failure.CodeClosed && code != failure.CodeUnreachable {
		return
	}
	if !slices.ContainsFunc(raw.Outputs, func(o capture.Output) bool { return o.Failure == code }) {
		return
	}
	done := make(map[string]bool, len(raw.Outputs))
	for _, o := range raw.Outputs {
		done[o.Command] = true
	}
	var pending []string
	for _, cmd := range plan {
		if !done[cmd] {
			pending = append(pending, cmd)
		}
	}
	if len(pending) > 0 {
		s.resume = &nativeContinuation{raw: raw, pending: pending, afterStatic: afterStatic}
	}
}

func (s *nativeSession) prepareConfig(ctx context.Context) {
	p := s.state.profile
	if len(p.config) != 1 {
		return
	}
	o, ok := s.available[p.config[0]]
	if !ok || !o.OK() {
		return
	}
	text, err := p.reader.VerifyOutput(ctx, o)
	if err == nil && text != "" {
		s.configText = text
		s.configRaw = capture.Capture{Host: s.d.Mgmt, Prompt: o.Prompt, Outputs: []capture.Output{o}}
	}
}

func (s *nativeSession) configuration(ctx context.Context) (string, error) {
	var err error
	source := cache.SourceReused
	if s.configText == "" {
		source = cache.SourceCollected
		if s.unavailable != nil {
			return "", s.unavailable
		}
		s.configText, s.configRaw, err = ops.CaptureConfigFor(ctx, s.d, s.Session)
	}
	s.configRaw, err = ops.BindCapture(s.d, s.configRaw, err)
	if s.round.events.Observe != nil {
		s.state.configRaw = s.configRaw
	}
	return s.round.archive.save(ctx, s.state, s.configText, s.configRaw, err, source)
}

func missingCommands(commands []string, available map[string]capture.Output) []string {
	var missing []string
	for _, cmd := range commands {
		if _, ok := available[cmd]; !ok {
			missing = append(missing, cmd)
		}
	}
	return missing
}

func (s *nativeSession) fromAvailable(commands []string) capture.Capture {
	c := capture.Capture{Host: s.d.Mgmt}
	for _, cmd := range commands {
		if o, ok := s.available[cmd]; ok {
			c.Outputs = append(c.Outputs, o)
			c.Prompt = o.Prompt
		}
	}
	return c
}

// The shared runner binds and charges each physical call before merging
// answers from another session or producer.
func (s *nativeSession) readCommands(ctx context.Context, commands []string) (capture.Capture, error) {
	return ops.CollectStage(ctx, s.Session, s.d, commands)
}

func (s *nativeSession) collectCommands(ctx context.Context, commands []string) (capture.Capture, error) {
	if len(s.available) == 0 && s.Session != nil {
		return s.readCommands(ctx, commands)
	}
	raw := s.fromAvailable(commands)
	if s.state.reused == nil {
		s.state.reused = make(map[string]bool, len(raw.Outputs))
	}
	for _, o := range raw.Outputs {
		s.state.reused[o.Command] = true
	}
	missing := missingCommands(commands, s.available)
	if len(missing) == 0 {
		return raw, nil
	}
	if s.Session == nil {
		if s.unavailable != nil {
			return raw, s.unavailable
		}
		return raw, failure.New(failure.CodeNoCreds, "runtime")
	}
	fresh, err := s.readCommands(ctx, missing)
	if fresh.Empty() {
		return raw, err
	}
	raw.Prompt = fresh.Prompt
	if len(raw.Outputs) == 0 {
		raw.Outputs = fresh.Outputs
		return raw, err
	}
	for _, o := range fresh.Outputs {
		if s.available == nil {
			s.available = map[string]capture.Output{}
		}
		s.available[o.Command] = o
	}
	// Preserve driver order even when producers supplied interleaved commands.
	return s.fromAvailable(commands), err
}

func (s *nativeDevice) reconcile(rc *cache.Receipt) {
	if !s.backup.NotRequested && s.backup.Backup == nil && s.backup.Failure == "" {
		s.backup.Failure = rc.Failure
	}
	for i := range rc.Dimensions {
		dim := &rc.Dimensions[i]
		if dim.Status == evidence.StatusUnsupported && len(dim.Commands) == 0 && slices.Contains(s.profile.dims, dim.Dimension) {
			dim.Status = evidence.StatusNotRequested
		}
		if dim.Dimension == swtele.DimConfigBackup {
			*dim = s.configReceipt()
			continue
		}

		for j := range dim.Commands {
			cmd := &dim.Commands[j]
			if cmd.Source == cache.SourceUnavailable && cmd.ObservedAt.IsZero() && cmd.Digest == "" && (cmd.Failure == failure.CodeTimeout || cmd.Failure == failure.CodeClosed) {
				cmd.Failure = failure.CodeIncomplete
			}
		}
	}
	rc.Identity = cache.ObservationIdentity(rc.Dimensions)
}

func (c *collector) full(ctx context.Context, targets []device.Device, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	out := workflow.CollectResult{Devices: len(targets), Backups: make(map[netip.Addr]workflow.NativeBackup)}
	r := nativeRound{collector: c, events: events, devices: make(map[netip.Addr]*nativeDevice, len(targets))}
	var ready []device.Device
	dimset := map[evidence.Dimension]bool{}
	if c.kind != "runtime" {
		dimset[swtele.DimConfigBackup] = true
	}
	for _, d := range targets {
		p := c.forCollection(d)
		if !vendors.HasProfile(d.Platform) || p == nil {
			out.Unsupported = append(out.Unsupported, d.Mgmt.String())
			out.Receipts = append(out.Receipts, cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeUnsupported})
			continue
		}
		r.devices[d.Mgmt] = &nativeDevice{profile: p, backup: workflow.NativeBackup{NotRequested: c.kind == "runtime"}}
		for _, dim := range p.dims {
			dimset[dim] = true
		}
		ready = append(ready, d)
	}
	dims := slices.Sorted(maps.Keys(dimset))
	if len(ready) == 0 {
		return out, workflow.ErrNoCaptures
	}
	if events.RoundInputs == nil {
		var err error
		ready, err = r.withCredentials(ctx, ready, dims, &out)
		if len(ready) == 0 {
			return out, err
		}
	}
	if c.raw == nil {
		return out, fmt.Errorf("%w: native raw store unavailable", ErrCollect)
	}
	if err := r.prepareArchive(&out); err != nil {
		return out, err
	}
	updates := collectionEvents(events, len(ready))
	request := ops.RefreshRequest{Devices: ready, Dimensions: dims, Probes: &r, Dialer: &r, Events: updates, Snapshots: c.snapshots, Workers: c.workers, Timeout: c.timeout, RequireIdentity: true, Policy: cache.Policy{Mode: cache.ModeLive, DefaultTTL: time.Hour}}
	processed := 0
	var consumeErr error
	err := ops.Read(ctx, request, func(group ops.Refreshed) error {
		consumeErr = r.acceptGroup(group, &out)
		if consumeErr != nil {
			return consumeErr
		}
		processed += len(group.Receipts)
		return nil
	})
	// ops.Read reports per-device failures both in receipts and in its joined
	// error. Valid members from the same round still form a publishable batch.
	if consumeErr != nil {
		return out, consumeErr
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if out.Collected == 0 && slices.ContainsFunc(out.Receipts, func(rc cache.Receipt) bool { return rc.Failure == failure.CodeNoCreds }) && !slices.ContainsFunc(out.Receipts, func(rc cache.Receipt) bool {
		return rc.Failure != failure.CodeNoCreds && rc.Failure != failure.CodeUnsupported
	}) {
		return out, ErrNoCredentials
	}
	if err != nil && out.Collected == 0 {
		return out, errors.Join(err, workflow.ErrNoCaptures)
	}
	if err != nil && processed != len(ready) {
		return out, fmt.Errorf("%w: %w", ErrCollect, err)
	}
	return out, nil
}

func (r *nativeRound) prepareArchive(out *workflow.CollectResult) error {
	if r.kind == "runtime" {
		return nil
	}
	if r.configurations == "" {
		return fmt.Errorf("%w: native configuration store unavailable", ErrCollect)
	}
	archive, err := openNativeConfigArchive(r.configurations)
	if err != nil {
		return err
	}
	r.archive = archive
	out.BackupText = archive.text
	return nil
}

func (r *nativeRound) acceptGroup(group ops.Refreshed, out *workflow.CollectResult) error {
	fresh := make(map[netip.Addr]capture.Capture, len(group.Captures))
	for _, raw := range group.Captures {
		fresh[raw.Host] = raw
	}
	for _, rc := range group.Receipts {
		h := rc.Device.Mgmt
		member := r.devices[h]
		member.reconcile(&rc)

		raw := fresh[h]
		if r.events.Observe != nil {
			all := capture.Capture{Host: h, DeviceKey: rc.DeviceKey(), Prompt: raw.Prompt, Outputs: slices.Concat(member.configRaw.Outputs, raw.Outputs)}
			if err := r.events.Observe(all); err != nil {
				return err
			}
			member.configRaw = capture.Capture{}
		}
		if slices.ContainsFunc(raw.Outputs, capture.Output.OK) || member.backup.Backup != nil && !raw.Empty() {
			if r.events.Consume != nil {
				if err := r.events.Consume(raw, &rc, member.backup, out.BackupText); err != nil {
					return err
				}
			} else {
				out.Captures = append(out.Captures, raw)
				out.Backups[h] = member.backup
			}
			out.Collected++
			if rc.Failure != "" {
				out.Partial = append(out.Partial, h.String())
			}
		} else {
			out.Failed = append(out.Failed, h.String())
		}
		out.Receipts = append(out.Receipts, rc)
	}
	return nil
}

func (r *nativeRound) withCredentials(ctx context.Context, targets []device.Device, dims []evidence.Dimension, out *workflow.CollectResult) ([]device.Device, error) {
	var blocked []error
	live := make([]device.Device, 0, len(targets))
	for _, d := range targets {
		err := r.CheckCredentials(ctx, d)
		if err == nil {
			live = append(live, d)
			continue
		}
		blocked = append(blocked, err)
		rc := ops.Receipt(d, r, dims, capture.Capture{}, cache.SourceUnavailable, err)
		r.devices[d.Mgmt].reconcile(&rc)
		out.Receipts = append(out.Receipts, rc)
		out.Failed = append(out.Failed, d.Mgmt.String())
	}
	return live, credentialsError(blocked)
}
