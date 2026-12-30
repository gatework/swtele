package workflow

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/lifecycle"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

// View is a loaded batch with its derived topology, and the previous
// batch when there is one.
type View struct {
	Ledger             *ledger.Ledger
	Manifest           ledger.Manifest
	Graph              *topology.Graph
	Prev               *ledger.Ledger
	previous           *View
	withPrev           bool
	selection          *ledger.Selection
	restrictedTopology bool
	// latestAtOpen distinguishes a deliberately selected historical batch
	// from a view overtaken by another publisher during collection.
	latestAtOpen string
}

// ComparisonBase returns the exact previously loaded view for publication projection.
func (v *View) ComparisonBase() *View { return v.previous }

// WithPrevious attaches the exact comparison batch to a transient query view.
func (v *View) WithPrevious(parent *View) *View {
	view := *v
	view.previous, view.withPrev = parent, parent != nil
	view.Prev = nil
	if parent != nil {
		view.Prev = parent.Ledger
	}
	return &view
}

// LocationOptions returns the correlation policy frozen at publication.
func (v *View) LocationOptions() locate.Options {
	return locate.Options{TrunkLimit: v.Manifest.TrunkLimit, MaxSkew: v.Manifest.ObservationSkew}
}

// Device returns the device matching query.
func (v *View) Device(query string) (*swtele.Device, error) {
	if d := v.Ledger.Device(query); d != nil {
		return d, nil
	}
	return nil, fmt.Errorf("%w: %s", ledger.ErrNoDevice, query)
}

// Locate answers endpoint queries.
func (v *View) Locate(query string, o locate.Options) locate.Location {
	return locate.New(v.Ledger, v.Graph, o).Locate(query)
}

// Sightings returns the endpoints located on access ports.
func (v *View) Sightings(o locate.Options) []locate.Sighting {
	return locate.New(v.Ledger, v.Graph, o).Sightings()
}

// Lifecycle judges the software of devs under p.
func (v *View) Lifecycle(p lifecycle.Policy, devs []*swtele.Device) map[*swtele.Device]lifecycle.Verdict {
	out := make(map[*swtele.Device]lifecycle.Verdict, len(devs))
	for _, d := range devs {
		out[d] = v.verdict(p, d)
	}
	return out
}

// LifecycleLabels returns display labels for the lifecycle verdicts.
func LifecycleLabels() map[lifecycle.Status]string {
	return map[lifecycle.Status]string{
		lifecycle.StatusBlocked: "运行禁用版本", lifecycle.StatusEndOfSupport: "软件已停止支持",
		lifecycle.StatusBelowMinimum: "版本低于最低要求", lifecycle.StatusEndOfSupportSoon: "软件即将停止支持",
		lifecycle.StatusNotTarget: "版本不是标准版本", lifecycle.StatusEndOfSale: "已停售",
		lifecycle.StatusUnknown: "版本未知", lifecycle.StatusUnmanaged: "无适用的版本规则", lifecycle.StatusCompliant: "合规",
	}
}

var lifecycleText = LifecycleLabels()

// lifecycleFinding renders a verdict as a finding about the device.
func lifecycleFinding(v lifecycle.Verdict) assess.Finding {
	f := v.Finding()
	f.Fields = append(f.Fields, evidence.Field{Key: "mgmt", Value: v.Device.Mgmt.String()})
	f.Subject = assess.NewSubject("device", v.Device.Name)
	f.Title = lifecycleText[v.Status]
	f.Detail = fmt.Sprintf("当前 %s", cmp.Or(v.Version, "-"))
	if v.Target != "" {
		f.Detail += "，标准版本 " + v.Target
	}
	if v.Rule != "" {
		f.Detail += "（规则 " + v.Rule + "）"
	}
	return f
}

// Trace returns the layer-2 path between two endpoints.
func (v *View) Trace(src, dst string, o locate.Options) path.Result {
	return path.New(v.Ledger, v.Graph, locate.New(v.Ledger, v.Graph, o)).Trace(src, dst)
}

// TraceLocations follows forwarding evidence between already resolved, scoped locations.
func (v *View) TraceLocations(src, dst locate.Location, o locate.Options) path.Result {
	return path.New(v.Ledger, v.Graph, locate.New(v.Ledger, v.Graph, o)).TraceLocations(src, dst)
}

// DeviceAssessment is the assessment of one device.
type DeviceAssessment struct {
	*check.Target
	Assessment assess.Assessment
	Lifecycle  lifecycle.Status
	coverage   evidence.Coverage
}

// AssessmentBinder attaches round-scoped evidence to a device without
// re-running its rules. Frozen and live assessments use identical targets.
func (v *View) AssessmentBinder(keep func(*swtele.Device) bool) func(*swtele.Device) DeviceAssessment {
	current := observations(v)
	previous := observations(v.previous)
	return func(d *swtele.Device) DeviceAssessment {
		t := &check.Target{Ledger: v.Ledger, Graph: v.Graph, Device: d, Selected: keep, Observed: current.complete, MaxSkew: v.Manifest.ObservationSkew}
		// Keep a skipped outcome for explicitly selected but unobserved
		// devices. Neither the baseline nor lifecycle policy can supply facts.
		available := current.available(d)
		if available && v.Prev != nil {
			if prior := v.Prev.ByMgmt(d.Identity.Mgmt); prior.SameObservation(d.Identity) && previous.available(prior) {
				p := *prior
				p.Coverage = previous.coverage(prior)
				t.Prev = &p
			}
		}
		coverage := current.coverage(d)
		return DeviceAssessment{Target: t, coverage: coverage}
	}
}

// Assess runs the risk catalog under policy over every device matching
// keep (nil keeps all).
func (v *View) Assess(ctx context.Context, policy assess.Policy, keep func(*swtele.Device) bool) ([]DeviceAssessment, error) {
	return v.AssessWith(ctx, policy, keep, AssessmentOptions{})
}

// AssessmentOptions configures lifecycle checks and safe logging of rule failures.
type AssessmentOptions struct {
	Lifecycle *lifecycle.Policy
	Logger    *slog.Logger
}

// AssessWith uses the batch's frozen policies in preference to current settings.
// A non-nil empty lifecycle policy explicitly disables lifecycle assessments.
func (v *View) AssessWith(ctx context.Context, policy assess.Policy, keep func(*swtele.Device) bool, opts AssessmentOptions) ([]DeviceAssessment, error) {
	eng, err := v.assessmentEngine(policy, &opts)
	if err != nil {
		return nil, err
	}
	bind := v.AssessmentBinder(keep)
	var out []DeviceAssessment
	for _, d := range v.Ledger.Devices() {
		if keep != nil && !keep(d) {
			continue
		}
		da := bind(d)
		coverage := da.coverage
		a, err := eng.Run(ctx, da.Target, check.Coverage(coverage))
		if err != nil {
			return nil, fmt.Errorf("workflow: assess %s: %w", d.Name(), err)
		}
		da.Assessment = a
		if opts.Lifecycle != nil && coverage.Status(swtele.DimVersion) != evidence.StatusNotRequested {
			observed := *d
			observed.Coverage = coverage
			verdict := v.verdict(*opts.Lifecycle, &observed)
			da.Lifecycle = verdict.Status
			if !verdict.Compliant() {
				f := lifecycleFinding(verdict)
				da.Assessment.Findings = append(da.Assessment.Findings, f)
				da.Assessment.Counts[f.Severity]++
			}
		}
		out = append(out, da)
	}
	slices.SortFunc(out, func(a, b DeviceAssessment) int {
		return cmp.Or(cmp.Compare(b.Assessment.Highest(), a.Assessment.Highest()), cmp.Compare(len(b.Assessment.Findings), len(a.Assessment.Findings)))
	})
	return out, nil
}

// LifecyclePolicy resolves the published policy, including an explicit
// decision to disable lifecycle evaluation. Transient views use fallback.
func (v *View) LifecyclePolicy(fallback *lifecycle.Policy) (*lifecycle.Policy, error) {
	raw := v.Manifest.LifecyclePolicy
	var policy *lifecycle.Policy
	switch {
	case raw == nil:
		policy = fallback
	case len(raw) > 0:
		p, err := lifecycle.Decode(raw)
		if err != nil {
			return nil, fmt.Errorf("workflow: decode batch lifecycle policy: %w", err)
		}
		policy = &p
	}
	return policy, nil
}

func (v *View) verdict(p lifecycle.Policy, d *swtele.Device) lifecycle.Verdict {
	id := d.Identity.Clone()
	id.Name = d.Name()
	id.Version = d.RunningVersion()
	id.Model = cmp.Or(d.System.Model, id.Model)
	return p.Evaluate(id, v.Ledger.At)
}

func (v *View) assessmentEngine(policy assess.Policy, opts *AssessmentOptions) (*assess.Engine[*check.Target], error) {
	if raw := v.Manifest.AssessPolicy; len(raw) > 0 {
		p, err := assess.DecodePolicy(raw)
		if err != nil {
			return nil, fmt.Errorf("workflow: decode batch assessment policy: %w", err)
		}
		policy = p
	}
	lp, err := v.LifecyclePolicy(opts.Lifecycle)
	if err != nil {
		return nil, err
	}
	opts.Lifecycle = lp
	cat, err := check.Catalog()
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	eng, err := assess.NewEngine(cat, policy, assess.Options{Logger: opts.Logger})
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	return eng, nil
}
