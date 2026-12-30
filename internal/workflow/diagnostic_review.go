package workflow

import (
	"maps"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/priority"
)

// DiagnosticEnd distinguishes a verified attachment from candidate locations.
type DiagnosticEnd struct {
	Batch      string              `json:"batch,omitempty"`
	Query      string              `json:"query"`
	Confidence locate.Confidence   `json:"confidence"`
	Level      string              `json:"level"`
	Conclusion string              `json:"conclusion"`
	Attachment *diagnosis.Subject  `json:"attachment,omitempty"`
	Candidates []diagnosis.Subject `json:"candidates,omitempty"`
}

// DiagnosticPath reports a topology observation without inferring reachability.
type DiagnosticPath struct {
	Status           path.Status        `json:"status"`
	Hops             []path.Hop         `json:"hops,omitempty"`
	FromBranches     []path.Branch      `json:"from_branches,omitempty"`
	ToBranches       []path.Branch      `json:"to_branches,omitempty"`
	Routes           []path.RouteBranch `json:"routes,omitempty"`
	RoutesTruncated  bool               `json:"routes_truncated,omitempty"`
	GatewayUnchecked bool               `json:"gateway_unchecked,omitempty"`
	Reason           string             `json:"reason,omitempty"`
	Unchecked        bool               `json:"unchecked"`
}

// DiagnosticReview compares observations, independently of notification state.
type DiagnosticReview struct {
	BeforeBatch string             `json:"before_batch,omitempty"`
	AfterBatch  string             `json:"after_batch,omitempty"`
	Before      string             `json:"before"`
	After       string             `json:"after"`
	Status      string             `json:"status"`
	Changes     []DiagnosticChange `json:"changes,omitempty"`
}

// DiagnosticChange is a single independently checked problem.
type DiagnosticChange struct {
	// ConfigChange records a change to the same field in the same two batches.
	// Its presence alone does not establish the cause of a service incident.
	ConfigChange *delta.PortConfigChange `json:"config_change,omitempty"`
	Rule         string                  `json:"rule"`
	Mgmt         string                  `json:"mgmt"`
	Port         string                  `json:"port,omitempty"`
	Status       string                  `json:"status"`
	Key          string                  `json:"key,omitempty"`
	BeforeDetail string                  `json:"before_detail,omitempty"`
	AfterDetail  string                  `json:"after_detail,omitempty"`
}

// DiagnosticObservation pairs the scoped report with its original proof.
// Endpoint MACs never need to be exposed as a side effect of a comparison.
type DiagnosticObservation struct {
	Report         diagnosis.Report
	Batch, Summary string
	Scope          map[string][]string
	Locations      []DiagnosticEnd
	Bindings       []locate.Location
	Review         *Review
	Path           *DiagnosticPath
	Gaps           []string
}

// TargetChanged also guards the scope boundary before a follow-up collection.
// A first-time location is allowed only in the previously authorized inventory.
func (d DiagnosticObservation) TargetChanged(next DiagnosticObservation) bool {
	if len(d.Locations) != len(next.Locations) {
		return true
	}
	for i, prior := range d.Locations {
		if i < len(d.Bindings) && i < len(next.Bindings) && bindingChanged(d.Bindings[i], next.Bindings[i]) {
			return true
		}
		before, after := prior.Attachment, next.Locations[i].Attachment
		if before != nil && (after == nil || before.Mgmt != after.Mgmt || swtele.InterfaceKey(before.Port) != swtele.InterfaceKey(after.Port)) {
			return true
		}
	}
	if d.Review != nil && next.Review != nil {
		for mgmt := range d.Scope {
			a, b := d.device(mgmt), next.device(mgmt)
			if a != nil && b != nil && !a.SameObservation(b.Identity) {
				return true
			}
		}
	}
	if d.unlocated() {
		return false
	}
	if !sameDiagnosticPath(d.Path, next.Path) {
		return true
	}
	return !maps.EqualFunc(d.Scope, next.Scope, func(a, b []string) bool {
		return slices.EqualFunc(a, b, func(x, y string) bool { return swtele.InterfaceKey(x) == swtele.InterfaceKey(y) })
	})
}

// Compare forwarding identities rather than sample times, counters, labels
// or the textual reason for an incomplete route.
func sameDiagnosticPath(a, b *DiagnosticPath) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.RoutesTruncated == b.RoutesTruncated && slices.EqualFunc(a.Hops, b.Hops, sameHop) &&
		slices.EqualFunc(a.FromBranches, b.FromBranches, sameAccessBranch) &&
		slices.EqualFunc(a.ToBranches, b.ToBranches, sameAccessBranch) &&
		slices.EqualFunc(a.Routes, b.Routes, sameRouteBranch)
}

func samePathGateway(a, b locate.Gateway) bool {
	return a.Mgmt == b.Mgmt && swtele.InterfaceKey(a.Interface) == swtele.InterfaceKey(b.Interface) &&
		a.VRF == b.VRF && a.VLAN == b.VLAN
}

func sameAccessBranch(a, b path.Branch) bool {
	if a.Gateway == nil != (b.Gateway == nil) || a.Gateway != nil && !samePathGateway(*a.Gateway, *b.Gateway) {
		return false
	}
	return a.Access.Mgmt == b.Access.Mgmt && a.Access.VLAN == b.Access.VLAN &&
		swtele.InterfaceKey(a.Access.Interface) == swtele.InterfaceKey(b.Access.Interface) &&
		slices.EqualFunc(a.Hops, b.Hops, sameHop)
}

func sameRouteBranch(a, b path.RouteBranch) bool {
	return samePathGateway(a.Gateway, b.Gateway) && a.Stop.Mgmt == b.Stop.Mgmt &&
		a.Stop.VRF == b.Stop.VRF && a.Stop.Lookup == b.Stop.Lookup &&
		slices.EqualFunc(a.Steps, b.Steps, func(x, y path.RouteStep) bool {
			return x.Mgmt == y.Mgmt && x.VRF == y.VRF && x.Lookup == y.Lookup && x.Prefix == y.Prefix &&
				x.Action == y.Action && x.Address == y.Address && x.NextHop.VRF == y.NextHop.VRF &&
				swtele.InterfaceKey(x.Interface) == swtele.InterfaceKey(y.Interface)
		})
}

func bindingChanged(a, b locate.Location) bool {
	x, okX := a.Attachment()
	y, okY := b.Attachment()
	return !a.MAC.IsZero() && !b.MAC.IsZero() && a.MAC != b.MAC ||
		okX && okY && (x.VLAN != y.VLAN || a.NetworkScope != b.NetworkScope || a.RoutingVRF != b.RoutingVRF)
}

func (d DiagnosticObservation) sameEndpointEvidence(next DiagnosticObservation) bool {
	if len(d.Locations) != len(d.Bindings) || len(next.Bindings) != len(d.Bindings) {
		return false
	}
	for i, a := range d.Bindings {
		b := next.Bindings[i]
		if a.Confidence == locate.Device && b.Confidence == locate.Device {
			continue
		}
		if !freshAttachment(a, b) {
			return false
		}
	}
	return true
}

func (d DiagnosticObservation) device(host string) *swtele.Device {
	if d.Review == nil || d.Review.devices[host].Target == nil {
		return nil
	}
	return d.Review.devices[host].Device
}

func sameHop(a, b path.Hop) bool {
	return a.Device != nil && b.Device != nil && a.Device.SameObservation(b.Device.Identity) &&
		swtele.InterfaceKey(a.In) == swtele.InterfaceKey(b.In) && swtele.InterfaceKey(a.Out) == swtele.InterfaceKey(b.Out) &&
		a.InVLAN == b.InVLAN && a.VLAN == b.VLAN && a.Routed == b.Routed
}

func (d DiagnosticObservation) unlocated() bool {
	return slices.ContainsFunc(d.Locations, func(l DiagnosticEnd) bool { return l.Attachment == nil })
}

func (d DiagnosticObservation) scopedIssues() []Ranked {
	if d.Review == nil {
		return nil
	}
	type identity struct {
		rule   assess.RuleID
		object string
	}
	selected := make(map[identity]bool, len(d.Report.Issues))
	for _, i := range d.Report.Issues {
		selected[identity{i.Finding.Rule, FindingObject(i.Finding)}] = true
	}
	var out []Ranked
	for _, ranked := range d.Review.Ranked {
		if selected[identity{ranked.Finding.Rule, FindingObject(ranked.Finding)}] {
			out = append(out, ranked)
		}
	}
	return out
}

// CompareDiagnostics checks that the same object was actually sampled again.
// A collection keeps its legacy stage status. A historical query instead
// summarizes verified changes to the original findings.
func CompareDiagnostics(before, after DiagnosticObservation, historical bool) *DiagnosticReview {
	r := &DiagnosticReview{BeforeBatch: before.Batch, AfterBatch: after.Batch, Before: before.Summary, After: after.Summary, Status: "rechecked"}
	if historical && (before.unlocated() || after.unlocated()) {
		r.Status = "incomplete"
		return r
	}
	if before.TargetChanged(after) || after.unlocated() {
		r.Status = "target_changed"
		return r
	}
	if historical && !before.sameEndpointEvidence(after) {
		r.Status = "incomplete"
		return r
	}
	if before.unlocated() {
		r.Status = "located"
		return r
	}
	previous, current := before.scopedIssues(), after.scopedIssues()
	seen := map[string]bool{}
	for _, issue := range previous {
		x := issue.Issue
		seen[x.Key] = true
		change := DiagnosticChange{Rule: x.Rule, Mgmt: x.Mgmt, Port: x.Port, Status: after.recheck(issue), Key: x.Key, BeforeDetail: issue.Finding.Detail}
		if after.Review != nil {
			if i, ok := after.Review.Index[x.Key]; ok {
				change.AfterDetail = after.Review.Ranked[i].Finding.Detail
			}
		}
		r.Changes = append(r.Changes, change)
	}
	for _, issue := range current {
		x := issue.Issue
		if seen[x.Key] {
			continue
		}
		state := "not_comparable"
		if before.Review != nil && before.Review.Cleared(x, true) {
			state = "new"
		}
		r.Changes = append(r.Changes, DiagnosticChange{Rule: x.Rule, Mgmt: x.Mgmt, Port: x.Port, Status: state, Key: x.Key, AfterDetail: issue.Finding.Detail})
	}
	if historical {
		r.linkConfigChanges(before, after)
		r.compareLinks(before, after)
		r.Status = r.outcome(before, after)
	}
	return r
}

// Index one comparison per affected device even in an alarm storm. Never
// associate other port changes or match on a management address alone.
func (r *DiagnosticReview) linkConfigChanges(before, after DiagnosticObservation) {
	type key struct{ port, field string }
	hosts := make(map[string]map[key]*delta.PortConfigChange)
	for i := range r.Changes {
		issue := &r.Changes[i]
		field := check.PortDriftField(assess.RuleID(issue.Rule))
		if field == "" || issue.Status == "not_comparable" || issue.Port == "" {
			continue
		}
		host := issue.Mgmt
		changes, seen := hosts[host]
		if !seen {
			changes = make(map[key]*delta.PortConfigChange)
			hosts[host] = changes
			a, b := before.device(host), after.device(host)
			if a == nil || b == nil || !before.Review.devices[host].coverage.Complete(swtele.DimConfig) || !after.Review.devices[host].coverage.Complete(swtele.DimConfig) {
				continue
			}
			facts, _ := delta.ComparePorts(a, b, "")
			for j := range facts {
				z := &facts[j]
				changes[key{z.Port, z.Field}] = z
			}
		}
		issue.ConfigChange = changes[key{swtele.InterfaceKey(issue.Port), field}]
	}
}

func (d DiagnosticObservation) recheck(old Ranked) string {
	if d.Review == nil {
		return "not_comparable"
	}
	x := old.Issue
	if idx, ok := d.Review.Index[x.Key]; ok {
		now := d.Review.Ranked[idx].Issue
		if !ChangesComparable(x, now) {
			return "not_comparable"
		}
		if now.Priority < x.Priority || now.Severity > x.Severity || now.Critical && !x.Critical {
			return "escalated"
		}
		return "persistent"
	}
	if d.Review.Cleared(x, false) {
		return "cleared"
	}
	if x.Rule == string(priority.LinkDown) {
		// A later DOWN may no longer be an UP→DOWN transition. Reuse
		// watch's physical proof, without mutating the current assessment.
		temp := *d.Review
		temp.Index, temp.Ranked = map[string]int{}, nil
		temp.RetainOutages(alert.Snapshot{Active: map[string]alert.Record{x.Key: {Issue: x, FirstSeen: x.ObservedAt}}})
		if len(temp.Ranked) == 1 && ChangesComparable(x, temp.Ranked[0].Issue) {
			return "persistent"
		}
	}
	return "not_comparable"
}

// A port can already be down in the first available batch, without an
// UP→DOWN transition. Never weaken the stronger proof required for an
// actual transition (including its peer and any alternate links).
func (r *DiagnosticReview) compareLinks(before, after DiagnosticObservation) {
	type key struct{ host, port string }
	links := map[key]bool{}
	for _, x := range r.Changes {
		if x.Rule == string(priority.LinkDown) || x.Rule == string(priority.AggregateDown) {
			links[key{x.Mgmt, swtele.InterfaceKey(x.Port)}] = true
		}
	}
	current := map[key]diagnosis.CheckResult{}
	for _, c := range after.Report.Checks {
		if c.Dimension == swtele.DimInterfaces {
			current[key{c.Subject.Mgmt, swtele.InterfaceKey(c.Subject.Port)}] = c
		}
	}
	for _, c := range before.Report.Checks {
		k := key{c.Subject.Mgmt, swtele.InterfaceKey(c.Subject.Port)}
		if c.Dimension != swtele.DimInterfaces || c.State != diagnosis.Abnormal || links[k] {
			continue
		}
		now := current[k]
		state := "not_comparable"
		if before.Review != nil && after.Review != nil && !c.At.IsZero() && now.At.After(c.At) {
			a, b := before.device(k.host), after.device(k.host)
			if b != nil && a.SameObservation(b.Identity) && diagnosticPortEnabled(a, c.Subject.Port) && diagnosticPortEnabled(b, c.Subject.Port) {
				switch now.State {
				case diagnosis.Normal:
					state = "cleared"
				case diagnosis.Abnormal:
					state = "persistent"
				}
			}
		}
		r.Changes = append(r.Changes, DiagnosticChange{Rule: "interfaces.oper", Mgmt: k.host, Port: c.Subject.Port, Status: state, BeforeDetail: c.Detail, AfterDetail: now.Detail})
	}
}

func diagnosticPortEnabled(d *swtele.Device, port string) bool {
	p := d.Interfaces.Get(port)
	return p != nil && p.Admin == swtele.StateUp && !p.Disabled(nil)
}

func (r *DiagnosticReview) outcome(before, after DiagnosticObservation) string {
	if len(before.Gaps)+len(after.Gaps) > 0 || len(r.Changes) == 0 {
		return "incomplete"
	}
	// One-time movement and restart observations require independent
	// confirmation. Quiet readings alone cannot clear them.
	for _, check := range before.Report.Checks {
		if check.State == diagnosis.Abnormal && check.Dimension != swtele.DimInterfaces {
			return "incomplete"
		}
	}
	var cleared, remaining, worse bool
	for _, c := range r.Changes {
		switch c.Status {
		case "cleared":
			cleared = true
		case "persistent":
			remaining = true
		case "new", "escalated":
			worse = true
		default:
			return "incomplete"
		}
	}
	switch {
	case worse || !cleared:
		return "persistent"
	case remaining:
		return "improved"
	case slices.ContainsFunc(after.Report.Checks, func(c diagnosis.CheckResult) bool { return c.State == diagnosis.Abnormal }):
		return "persistent"
	}
	// Only the original problems were proved clear. Partial coverage for
	// other dimensions still propagates to the result envelope.
	return "recovered"
}
