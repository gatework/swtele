package workflow

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/lifecycle"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/priority"
	"github.com/gatework/swtele/topology"
)

// Ranked connects the technical observation, its operational priority and
// the durable identity used to match notifications across observations.
type Ranked struct {
	Issue   alert.Issue
	Finding assess.Finding
	Rank    priority.Result
}

// Review evaluates a single immutable view. Its graph and rule metadata
// are shared across all findings, including the recovery pass.
type Review struct {
	Ranked  []Ranked
	Index   map[string]int
	engine  *priority.Engine
	devices map[string]DeviceAssessment
	catalog *assess.Catalog[*check.Target]
	policy  string
}

type proof struct {
	Policy  string
	Subject assess.Subject
	Fields  []evidence.Field
	Peer    string
	Samples []time.Time
}

// ReviewIssues adds link checks to the already selected assessments. A
// historical graph is used only with its own acquisition scope.
func (v *View) ReviewIssues(environment string, policy priority.Policy, assessments []DeviceAssessment) (*Review, error) {
	cat, err := check.Catalog()
	if err != nil {
		return nil, err
	}
	var previous *topology.Graph
	if v.previous != nil {
		previous = v.previous.Graph
	}
	if previous == nil && v.Prev != nil {
		previous = topology.Build(v.Prev)
	}
	opts := priority.Options{Restricted: v.restrictedTopology || v.selection != nil || len(v.Manifest.Devices) > v.Ledger.Len(), Current: observations(v).round, Previous: observations(v.previous).round, MaxSkew: v.Manifest.ObservationSkew, Ledger: v.Ledger, Prior: v.Prev}
	engine := priority.New(policy, v.Graph, previous, opts)
	raw, err := json.Marshal(policy)
	if err != nil {
		return nil, fmt.Errorf("workflow: encode priority policy: %w", err)
	}
	digest := evidence.NewHasher("swtele/review/v1").String("priority", string(raw)).String("assessment", string(v.Manifest.AssessPolicy)).String("lifecycle", string(v.Manifest.LifecyclePolicy)).Sum()
	r := &Review{catalog: cat, engine: engine, policy: string(digest), Index: map[string]int{}, devices: map[string]DeviceAssessment{}}
	for _, a := range assessments {
		d := a.Device
		r.devices[d.Identity.Mgmt.String()] = a
		for _, f := range slices.Concat(a.Assessment.Findings, engine.Findings(d)) {
			if err := r.add(environment, d, f); err != nil {
				return nil, err
			}
		}
	}
	return r, nil
}

func fieldValue(f assess.Finding, key string) string {
	for _, field := range f.Fields {
		if field.Key == key {
			return field.Value
		}
	}
	return ""
}

// FindingObject is stable across aliases, names, value changes and batches.
// Lane, direction and the peer remain distinct failure subjects.
func FindingObject(f assess.Finding) string {
	subject := assess.NewSubject("device", fieldValue(f, "mgmt"))
	for i, p := range f.Subject.Parts() {
		if i == 0 {
			continue
		}
		if p.Kind == "interface" {
			p.Key = swtele.InterfaceKey(p.Key)
		}
		subject = subject.Child(p.Kind, p.Key)
	}
	for _, key := range []string{"lane", "direction", "component", "vrf", "family", "process", "router_id", "peer_mgmt", "peer_port"} {
		if value := fieldValue(f, key); value != "" {
			if key == "peer_port" {
				value = swtele.InterfaceKey(value)
			}
			subject = subject.Child(key, value)
		}
	}
	path, _ := subject.MarshalText()
	return string(path)
}

// Cleared checks that an absent finding really was tested on the same
// device incarnation. It is also used in reverse to prove a new finding.
func (r *Review) Cleared(x alert.Issue, prior bool) bool {
	if _, found := r.Index[x.Key]; found {
		return false
	}
	a, ok := r.devices[x.Mgmt]
	if !ok || swtele.ObservationKey(a.Device.Identity) != x.Generation {
		return false
	}
	var p proof
	if json.Unmarshal(x.Proof, &p) != nil || p.Policy != r.policy {
		return false
	}
	f := assess.Finding{Rule: assess.RuleID(x.Rule), Subject: p.Subject, Fields: p.Fields}
	if !r.comparable(a, f, p.Peer) {
		return false
	}
	dims := r.dimensions(f)
	now := sampleClocks(a.Device, dims)
	if p.Peer != "" {
		addr, err := netip.ParseAddr(fieldValue(f, "peer_mgmt"))
		if err != nil {
			return false
		}
		now = append(now, sampleClocks(a.Ledger.ByMgmt(addr), dims)...)
	}
	return advanced(p.Samples, now, prior)
}

// ChangesComparable requires the same check and strictly ordered evidence,
// including both ends of a cable. A later ledger can reuse older samples.
func ChangesComparable(before, after alert.Issue) bool {
	if before.Key != after.Key || before.Generation != after.Generation {
		return false
	}
	var x, y proof
	if json.Unmarshal(before.Proof, &x) != nil || json.Unmarshal(after.Proof, &y) != nil || x.Peer != y.Peer || x.Policy != y.Policy {
		return false
	}
	return advanced(x.Samples, y.Samples, false)
}

func advanced(then, now []time.Time, prior bool) bool {
	if len(now) == 0 || len(then) != len(now) {
		return false
	}
	for i, t := range now {
		if t.IsZero() || then[i].IsZero() || prior && !t.Before(then[i]) || !prior && !t.After(then[i]) {
			return false
		}
	}
	return true
}

func hasSubObject(f assess.Finding) bool {
	for _, p := range f.Subject.Parts() {
		if p.Kind != "device" && p.Kind != "interface" {
			return true
		}
	}
	return fieldValue(f, "lane") != "" || fieldValue(f, "direction") != "" || fieldValue(f, "component") != ""
}

// Round prepares notification inputs without modifying the ledger or store.
func (r *Review) Round(snapshot alert.Snapshot, batch string, published, now time.Time, policy alert.Policy) alert.Round {
	out := alert.Round{Batch: batch, At: now.UTC(), PublishedAt: published.UTC(), Policy: policy, Issues: make([]alert.Issue, 0, len(r.Ranked))}
	for _, ranked := range r.Ranked {
		out.Issues = append(out.Issues, ranked.Issue)
	}
	for key, x := range snapshot.Active {
		if r.Cleared(x.Issue, false) {
			out.Resolved = append(out.Resolved, key)
		}
	}
	slices.Sort(out.Resolved)
	return out
}

func (r *Review) add(env string, d *swtele.Device, f assess.Finding) error {
	rank := r.engine.Evaluate(d, f)
	id := d.Identity
	generation := swtele.ObservationKey(id)
	key := evidence.NewHasher("swtele/issue/v1").String("environment", env).String("generation", generation).
		String("rule", string(f.Rule)).String("object", FindingObject(f)).Sum()
	dims := r.dimensions(f)
	p := proof{Policy: r.policy, Subject: f.Subject, Samples: sampleClocks(d, dims)}
	for _, field := range f.Fields {
		switch field.Key {
		case "mgmt", "aggregate", "alarm", "component", "criterion", "family", "lane", "lanes", "loss_budget", "peer_mgmt", "peer_port", "previous_members", "process", "router_id", "vrf", "direction", "edge_port", "counter":
			p.Fields = append(p.Fields, field)
		}
	}
	if addr, err := netip.ParseAddr(fieldValue(f, "peer_mgmt")); err == nil {
		if peer := r.devices[id.Mgmt.String()].Ledger.ByMgmt(addr); peer != nil {
			p.Peer = swtele.ObservationKey(peer.Identity)
			p.Samples = append(p.Samples, sampleClocks(peer, dims)...)
		}
	}
	body, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("workflow: encode comparison proof: %w", err)
	}
	issue := alert.Issue{Key: string(key), Device: cmp.Or(id.ID, id.Mgmt.String()), Mgmt: id.Mgmt.String(),
		Generation: generation, Subject: f.Subject.String(), SubObject: hasSubObject(f), Port: rank.Port, Site: id.Site, Role: id.Role, Rule: string(f.Rule), Summary: f.Title,
		Severity: f.Severity, Priority: rank.Priority, Group: rank.Group, Critical: rank.Critical, Primary: rank.Primary,
		ObservedAt: observationTime(d, p.Samples), Proof: body}
	if i, ok := r.Index[issue.Key]; ok {
		if r.Ranked[i].Issue.Priority > rank.Priority {
			r.Ranked[i] = Ranked{issue, f, rank}
		}
		return nil
	}
	r.Index[issue.Key] = len(r.Ranked)
	r.Ranked = append(r.Ranked, Ranked{issue, f, rank})
	return nil
}

func (r *Review) dimensions(f assess.Finding) []evidence.Dimension {
	switch f.Rule {
	case priority.LinkDown:
		return []evidence.Dimension{swtele.DimInterfaces}
	case priority.AggregateDown:
		return []evidence.Dimension{swtele.DimAggregates, swtele.DimInterfaces}
	}
	if strings.HasPrefix(string(f.Rule), "lifecycle.") {
		return []evidence.Dimension{swtele.DimVersion}
	}
	if rule, ok := r.catalog.Lookup(f.Rule); ok {
		dims := check.ComparisonDimensions(f, rule.Meta().Requires)
		if slices.Contains(dims, check.DimRoutingPeers) {
			parts := f.Subject.Parts()
			if len(parts) > 0 {
				return []evidence.Dimension{swtele.Peer{Proto: swtele.Protocol(parts[len(parts)-1].Kind)}.Dimension()}
			}
		}
		return dims
	}
	return nil
}

func sampleClocks(d *swtele.Device, dims []evidence.Dimension) []time.Time {
	times := make([]time.Time, len(dims))
	for i, dim := range dims {
		times[i] = d.CollectedAt(dim).UTC()
	}
	return times
}

// Use the oldest required observation to avoid refreshing an incident from
// one side only. The fallback is for display and cannot prove a transition.
func observationTime(d *swtele.Device, times []time.Time) time.Time {
	var oldest time.Time
	for _, at := range times {
		if !at.IsZero() && (oldest.IsZero() || at.Before(oldest)) {
			oldest = at
		}
	}
	if oldest.IsZero() {
		return d.Observed.UTC()
	}
	return oldest
}

func (r *Review) comparable(a DeviceAssessment, f assess.Finding, peer string) bool {
	dims := r.dimensions(f)
	if !a.coverage.Complete(dims...) {
		return false
	}
	if raw := fieldValue(f, "peer_mgmt"); raw != "" {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return false
		}
		d := a.Ledger.ByMgmt(addr)
		if d == nil || swtele.ObservationKey(d.Identity) != peer || a.Observed == nil || !a.Observed(d, dims...) {
			return false
		}
	}
	if f.Rule == priority.LinkDown || f.Rule == priority.AggregateDown {
		return r.engine.Recovered(a.Device, f)
	}
	if strings.HasPrefix(string(f.Rule), "lifecycle.") {
		return a.Lifecycle != "" && a.Lifecycle != lifecycle.StatusUnmanaged && (a.Lifecycle != lifecycle.StatusUnknown || f.Rule == "lifecycle.unknown")
	}
	return slices.ContainsFunc(a.Assessment.Rules, func(o assess.RuleOutcome) bool { return o.Rule == f.Rule && o.State == assess.RuleRan }) && a.Comparable(f)
}
