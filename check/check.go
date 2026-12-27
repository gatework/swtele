// Package check is the risk catalog of the ledger: netops assess rules
// over one device in its fleet context (topology, previous observation).
// A rule declares the dimensions it reads; the engine skips it with
// "insufficient evidence" when one was not observed, so a missing command
// never reads as a healthy device.
package check

import (
	"fmt"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// DimRoutingPeers is satisfied by a complete OSPF or BGP observation.
// Each finding still requires complete coverage of its own protocol.
const DimRoutingPeers evidence.Dimension = "routing_peers"

// Coverage derives the rule inputs for Catalog from device or receipt coverage.
func Coverage(c evidence.Coverage) evidence.Coverage {
	if c.Complete(swtele.DimOSPF) || c.Complete(swtele.DimBGP) {
		return c.With(DimRoutingPeers, evidence.StatusComplete)
	}
	return c
}

// Target is what a rule evaluates: one device, the fleet around it, and
// the same device in the previous batch (nil when there is none).
type Target struct {
	Ledger *ledger.Ledger
	Graph  *topology.Graph
	Device *swtele.Device
	Prev   *swtele.Device
	// MaxSkew bounds the elapsed time between all samples used in a link check.
	MaxSkew time.Duration
	// Selected limits the reporting endpoints of symmetric link rules. Nil selects all.
	Selected func(*swtele.Device) bool
	// Observed checks the model and its batch receipt, including an unavailable peer.
	Observed func(*swtele.Device, ...evidence.Dimension) bool
}

// Elapsed returns the interval between distinct counter observations.
func (t *Target) Elapsed() time.Duration {
	if t.Prev == nil || !t.Prev.Coverage.Status(swtele.DimCounters).Complete() {
		return 0
	}
	return t.Device.SampleInterval(t.Prev, swtele.DimCounters)
}

func (t *Target) complete(d *swtele.Device, dims ...evidence.Dimension) bool {
	if t.Observed != nil {
		return t.Observed(d, dims...)
	}
	return d.Coverage.Complete(dims...)
}

func (t *Target) confirmed(l topology.Link, dims ...evidence.Dimension) bool {
	return l.ConfirmedWith(dims...) && t.observedLink(l, dims...)
}

func (t *Target) observedLink(l topology.Link, dims ...evidence.Dimension) bool {
	var w topology.Window
	for _, d := range []*swtele.Device{l.A.Device, l.B.Device} {
		if d == nil || !t.complete(d, swtele.DimNeighbors) || !t.complete(d, dims...) {
			return false
		}
		if t.MaxSkew <= 0 {
			continue
		}
		var ok bool
		w, ok = w.Add(d.CollectedAt(swtele.DimNeighbors), t.MaxSkew)
		if !ok {
			return false
		}
		for _, dim := range dims {
			w, ok = w.Add(d.CollectedAt(dim), t.MaxSkew)
			if !ok {
				return false
			}
		}
	}
	return true
}

// Rule kinds.
type rule = assess.Rule[*Target]

// Catalog returns every rule.
func Catalog() (*assess.Catalog[*Target], error) {
	rules := make([]rule, 0, 40)
	rules = append(rules, opticsRules()...)
	rules = append(rules, counterRules()...)
	rules = append(rules, flapRules()...)
	rules = append(rules, healthRules()...)
	rules = append(rules, stackRules()...)
	rules = append(rules, lagRules()...)
	rules = append(rules, routingRules()...)
	rules = append(rules, linkRules()...)
	rules = append(rules, configRules()...)
	c, err := assess.NewCatalog(rules...)
	if err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	return c, nil
}

func dims(d ...evidence.Dimension) []evidence.Dimension { return d }

func deviceSubject(d *swtele.Device) assess.Subject {
	return assess.NewSubject("device", d.Name())
}

func portSubject(d *swtele.Device, port string) assess.Subject {
	return deviceSubject(d).Child("interface", port)
}

func finding(t *Target, subject assess.Subject, title, detail string, fields ...evidence.Field) assess.Finding {
	return assess.Finding{
		Subject: subject, Title: title, Detail: detail,
		Fields: append([]evidence.Field{{Key: "mgmt", Value: t.Device.Identity.Mgmt.String()}}, fields...),
	}
}

func field(k string, v any) evidence.Field { return evidence.Field{Key: k, Value: fmt.Sprint(v)} }

// physicalUp returns the physical ports that are up.
func physicalUp(d *swtele.Device) []*swtele.Interface {
	var out []*swtele.Interface
	for _, i := range d.Interfaces.All() {
		if i.Kind == swtele.KindPhysical && i.Up() {
			out = append(out, i)
		}
	}
	return out
}

func prevInterface(t *Target, name string) *swtele.Interface {
	if t.Prev == nil {
		return nil
	}
	return t.Prev.Interfaces.Get(name)
}
