package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// replayRound satisfies the normal workflow inventory and collector ports.
// Inputs are consumed synchronously, with at most one device's raw outputs in
// memory. No lookup can use the current inventory or a parent ledger.
type replayRound struct {
	input      *OfflineEvidence
	expected   environment.BatchSummary
	at         time.Time
	report     RecoveryReport
	identities map[netip.Addr]device.Device
	source     workflow.Source
	archive    *nativeConfigArchive
}

func newReplayRound(input *OfflineEvidence, b environment.BatchSummary, at time.Time) *replayRound {
	return &replayRound{input: input, expected: b, at: at, identities: make(map[netip.Addr]device.Device, b.Members),
		report: RecoveryReport{CollectionID: b.ID, Selected: b.Members, ProjectionStatus: "not_requested"}}
}

func (p *replayRound) ByAddr(host netip.Addr) (device.Device, bool) {
	d, ok := p.identities[host]
	return d, ok
}

func (p *replayRound) Source() workflow.Source { return p.source }

func (p *replayRound) Collect(ctx context.Context, sel device.Selector, parent *ledger.Ledger, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	out := workflow.CollectResult{Devices: p.report.Selected}
	if parent != nil || !sel.Empty() || events.Consume == nil || p.archive == nil {
		return out, errors.New("只能离线重建完整的独立采集批次")
	}
	err := p.scan(ctx, func(m environment.Member, backup workflow.NativeBackup) error {
		r := m.Receipt
		host := m.Device.Mgmt.String()
		if r.Source == cache.SourceUnavailable {
			out.Failed = append(out.Failed, host)
		} else {
			if err := events.Consume(m.Capture, &r, backup, p.archive.text); err != nil {
				return err
			}
			out.Collected++
			if r.Failure != "" {
				out.Partial = append(out.Partial, host)
			}
		}
		out.Receipts = append(out.Receipts, r)
		return nil
	})
	return out, err
}

func (p *replayRound) scan(ctx context.Context, consume func(environment.Member, workflow.NativeBackup) error) error {
	ctx = environment.WithPrivateEnvironment(ctx, p.input.name)
	summary, err := environment.WalkCollectionMembers(ctx, p.input.path, App, p.report.CollectionID, device.Selector{}, func(m environment.Member) error {
		host := m.Device.Mgmt
		if _, ok := p.identities[host]; ok || !host.IsValid() || m.Receipt.Device.Mgmt != host || m.Receipt.IdentityConflict() {
			return errors.New("采集成员身份冲突，拒绝重建")
		}
		p.identities[host] = m.Device
		p.report.Outputs += len(m.Capture.Outputs)
		var backup workflow.NativeBackup
		switch m.Receipt.Source {
		case cache.SourceUnavailable:
			p.report.Failed++
		case cache.SourceCollected, cache.SourceReused:
			var err error
			backup, err = p.configuration(ctx, &m)
			if err != nil {
				return err
			}
			if m.Capture.Empty() {
				return errors.New("缺少可独立重建台账的运行态证据")
			}
			if m.Receipt.Failure != "" {
				p.report.Partial++
			} else {
				p.report.Complete++
			}
		case cache.SourceFallback, cache.SourceStored:
			return errors.New("只读查询或历史回退不能代替本轮采集")
		default:
			return errors.New("采集来源不支持离线重建")
		}
		if consume != nil {
			return consume(m, backup)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if summary != p.expected || len(p.identities) != p.report.Selected {
		return environment.ErrGenerationChanged
	}
	p.report.Verified = true
	return nil
}

var errConfigProof = errors.New("运行配置原始证据或采集步骤不完整")

// Native collections persist configuration procedure outputs first, then
// runtime probes. Never interpret a configuration body as runtime telemetry.
// A failed configuration must remain unavailable and must not resurrect an
// earlier archive or be promoted based on a plausible-looking body.
func (p *replayRound) configuration(ctx context.Context, m *environment.Member) (workflow.NativeBackup, error) {
	backup := workflow.NativeBackup{NotRequested: true}
	i := slices.IndexFunc(m.Receipt.Dimensions, func(d cache.DimensionReceipt) bool { return d.Dimension == swtele.DimConfigBackup })
	if i < 0 {
		return backup, nil
	}
	d := m.Receipt.Dimensions[i]
	if d.Status == evidence.StatusNotRequested || d.Status == evidence.StatusUnsupported {
		return backup, nil
	}
	backup.NotRequested = false
	plan := nativeMemberProfile(m.Device, false)
	if plan == nil {
		return backup, errConfigProof
	}
	n := 0
	for _, proof := range d.Commands {
		if proof.Digest == "" {
			continue
		}
		if n >= len(m.Capture.Outputs) || n >= len(plan.config) {
			return backup, errConfigProof
		}
		o := m.Capture.Outputs[n]
		if o.Command != plan.config[n] || proof.Command != o.Command || proof.Digest != o.Digest() || !o.RecordedAt.Equal(proof.ObservedAt) || !matchesCollection(o, proof) {
			return backup, errConfigProof
		}
		n++
	}
	procedure := m.Capture
	procedure.Outputs = m.Capture.Outputs[:n:n]
	m.Capture.Outputs = m.Capture.Outputs[n:]
	if !d.Status.Complete() {
		return backup, nil
	}
	if n == 0 || n != len(plan.config) || n != len(d.Commands) {
		return backup, errConfigProof
	}
	text, err := verifyProcedure(ctx, m.Device, plan, procedure)
	if err != nil || text == "" {
		if ctx.Err() != nil {
			return backup, ctx.Err()
		}
		return backup, errConfigProof
	}
	p.report.VerifiedConfigurations++
	if p.archive != nil {
		state := nativeDevice{profile: plan}
		if _, err := p.archive.save(ctx, &state, text, procedure, nil, d.Source); err != nil {
			return backup, err
		}
		backup = state.backup
	}
	return backup, nil
}

// PAN-OS has multiple guards around the configuration body. Reclassify each
// recorded answer through the driver grammar and require the complete ordered
// procedure from a single observed session, including repeated guard probes.
func verifyProcedure(ctx context.Context, d device.Device, plan *platformPlan, c capture.Capture) (string, error) {
	if len(c.Outputs) == 1 {
		return plan.reader.VerifyOutput(ctx, c.Outputs[0])
	}
	reg, err := collectionDrivers()
	if err != nil {
		return "", err
	}
	drv, err := reg.Lookup(vendors.DriverPlatform(d.Platform))
	if err != nil {
		return "", err
	}
	steps := plan.reader.Steps()
	if len(steps) == 0 || len(steps) != len(c.Outputs) {
		return "", errConfigProof
	}
	replies := make([]terminal.Response, len(steps))
	for i, o := range c.Outputs {
		if !o.OK() || o.Command != steps[i].Text || o.CollectionID == "" || o.CollectionID != c.Outputs[0].CollectionID || i > 0 && o.RecordedAt.Before(c.Outputs[i-1].RecordedAt) {
			return "", errConfigProof
		}
		lines, err := o.Body(ctx, nil)
		if err != nil {
			return "", err
		}
		body := make([]string, len(lines))
		for j, line := range lines {
			body[j] = line.Text
		}
		replies[i], err = drv.Grammar().RecordedResponse(steps[i], body)
		if err != nil {
			return "", err
		}
		replies[i].Prompt = o.Prompt
	}
	return plan.reader.CleanConfig(replies)
}
