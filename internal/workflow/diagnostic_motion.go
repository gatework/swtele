package workflow

import (
	"fmt"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

// DiagnosticMotion compares only verified wired attachments from consecutive
// ledger observations. An AP uplink, an ambiguous result or an aging FDB entry
// cannot establish movement of an individual endpoint.
func (v *View) DiagnosticMotion(now locate.Location) (diagnosis.CheckResult, bool) {
	if v.previous == nil || now.MAC.IsZero() || now.WiredLevel() != string(locate.Exact) {
		return diagnosis.CheckResult{}, false
	}
	b, ok := now.Attachment()
	if !ok || b.VLAN == 0 || b.ObservedAt.IsZero() {
		return diagnosis.CheckResult{}, false
	}
	current := v.Ledger.Device(b.Mgmt)
	if current == nil {
		return diagnosis.CheckResult{}, false
	}
	old := *v.previous
	if old.Graph == nil {
		old.Graph = topology.Build(old.Ledger)
	}
	opts := old.LocationOptions()
	opts.Site, opts.VLAN, opts.VRF = current.Identity.Site, b.VLAN, now.RoutingVRF
	previous := old.Locate(now.Query, opts)
	a, ok := previous.Attachment()
	if !ok || !freshAttachment(previous, now) {
		return diagnosis.CheckResult{}, false
	}
	prior := old.Ledger.Device(a.Mgmt)
	if prior == nil || prior.Identity.Site != current.Identity.Site || !observations(&old).complete(prior, swtele.DimMAC, swtele.DimInterfaces, swtele.DimNeighbors) || !observations(v).complete(current, swtele.DimMAC, swtele.DimInterfaces, swtele.DimNeighbors) {
		return diagnosis.CheckResult{}, false
	}
	// A selector cannot authorize disclosure of the former location on
	// another device missing from the selected, identity-checked view.
	if !v.Ledger.ByMgmt(prior.Identity.Mgmt).SameObservation(prior.Identity) || !old.Ledger.ByMgmt(current.Identity.Mgmt).SameObservation(current.Identity) {
		return diagnosis.CheckResult{}, false
	}
	if a.Mgmt == b.Mgmt && swtele.InterfaceKey(a.Interface) == swtele.InterfaceKey(b.Interface) {
		return diagnosis.CheckResult{}, false
	}
	return diagnosis.CheckResult{
		Subject:   diagnosis.Subject{Device: b.Device, Mgmt: b.Mgmt, Port: b.Interface},
		Dimension: swtele.DimMAC, At: b.ObservedAt, Name: "MAC 学习口变化", State: diagnosis.Abnormal,
		Detail: fmt.Sprintf("VLAN %d，%s %s → %s %s", b.VLAN, a.Mgmt, a.Interface, b.Mgmt, b.Interface),
	}, true
}

// An IP query needs new address evidence as well as a new FDB observation.
// Clock order is checked against every original binding in the same scope.
func freshAttachment(previous, now locate.Location) bool {
	a, okA := previous.Attachment()
	b, okB := now.Attachment()
	if !okA || !okB || previous.WiredLevel() != string(locate.Exact) || now.WiredLevel() != string(locate.Exact) ||
		previous.MAC.IsZero() || previous.MAC != now.MAC || a.VLAN != b.VLAN || a.ObservedAt.IsZero() || !b.ObservedAt.After(a.ObservedAt) {
		return false
	}
	if !previous.IP.IsValid() {
		return !now.IP.IsValid()
	}
	if previous.IP != now.IP || len(previous.Bindings) == 0 || len(now.Bindings) == 0 {
		return false
	}
	latest := previous.Bindings[0]
	for _, old := range previous.Bindings {
		if old.ObservedAt.IsZero() {
			return false
		}
		if old.ObservedAt.After(latest.ObservedAt) {
			latest = old
		}
	}
	for _, current := range now.Bindings {
		if current.Site != latest.Site || current.VRF != latest.VRF || current.VLAN != latest.VLAN || !current.ObservedAt.After(latest.ObservedAt) {
			return false
		}
	}
	return true
}
