package workflow

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/lifecycle"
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
	Ledger    *ledger.Ledger
	Manifest  ledger.Manifest
	Graph     *topology.Graph
	Prev      *ledger.Ledger
	previous  *View
	withPrev  bool
	selection *ledger.Selection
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
		id := d.Identity.Clone()
		id.Name = d.Name()
		id.Version = d.RunningVersion()
		id.Model = cmp.Or(d.System.Model, id.Model)
		out[d] = p.Evaluate(id, v.Ledger.At)
	}
	return out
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
}

// Assess runs the risk catalog under policy over every device matching
// keep (nil keeps all).
func (v *View) Assess(ctx context.Context, policy assess.Policy, keep func(*swtele.Device) bool) ([]DeviceAssessment, error) {
	cat, err := check.Catalog()
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	eng, err := assess.NewEngine(cat, policy, assess.Options{})
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	current := observations(v)
	previous := observations(v.previous)
	var out []DeviceAssessment
	for _, d := range v.Ledger.Devices() {
		if keep != nil && !keep(d) || current.unavailable[d.Identity.Mgmt.String()] {
			continue
		}
		t := &check.Target{Ledger: v.Ledger, Graph: v.Graph, Device: d, Selected: keep, Observed: current.complete}
		if v.Prev != nil && !previous.unavailable[d.Identity.Mgmt.String()] {
			prior := v.Prev.ByMgmt(d.Identity.Mgmt)
			if prior.SameObservation(d.Identity) {
				t.Prev = prior
			}
			if t.Prev != nil && previous.receipts[d.Identity.Mgmt] != nil {
				p := *t.Prev
				p.Coverage = previous.coverage(&p)
				t.Prev = &p
			}
		}
		a, err := eng.Run(ctx, t, check.Coverage(current.coverage(d)))
		if err != nil {
			return nil, fmt.Errorf("workflow: assess %s: %w", d.Name(), err)
		}
		out = append(out, DeviceAssessment{Target: t, Assessment: a})
	}
	slices.SortFunc(out, func(a, b DeviceAssessment) int {
		return cmp.Or(cmp.Compare(b.Assessment.Highest(), a.Assessment.Highest()), cmp.Compare(len(b.Assessment.Findings), len(a.Assessment.Findings)))
	})
	return out, nil
}
