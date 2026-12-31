package cli

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/locate"
)

// Retry only a visible choice in the original publication. Selecting a
// candidate is the caller's decision, never a request for fresh evidence.
func (a *app) diagnosticChoices(cmd *cobra.Command, d *diagnosticSnapshot, o diagnosticOptions) ([]string, []workflow.Action) {
	if cmd == nil || d.s == nil || d.result.Batch == "" || o.collect {
		return nil, nil
	}
	var commands []string
	var actions []workflow.Action
	add := func(target string, f locationFilter) {
		if len(actions) == 10 {
			return
		}
		args, params := choiceArgs(target, f, o)
		params["batch"] = d.result.Batch
		a.bindActionScope(cmd, d.s, params)
		commands = append(commands, a.diagnosticCommand(cmd, d.result.Batch, args...))
		actions = append(actions, workflow.Action{Operation: "swtele.diagnose", Arguments: params})
	}
	for i, end := range d.result.Locations {
		if end.Confidence != locate.Ambiguous || end.Batch != d.result.Batch {
			continue
		}
		if o.Device {
			start, stop, _ := o.output.page(len(end.Candidates), true)
			for _, c := range end.Candidates[start:stop] {
				f := o.filter
				f.site = cmp.Or(f.site, d.siteOf(c.Mgmt))
				add(c.Mgmt, f)
			}
		} else if i < len(d.locations) {
			for _, f := range d.narrowerScopes(d.locations[i], o.filter) {
				add(end.Query, f)
			}
		}
	}
	return commands, actions
}

func (d *diagnosticSnapshot) siteOf(mgmt string) string {
	ip, err := netip.ParseAddr(mgmt)
	if err == nil {
		if dev := d.s.v.Ledger.ByMgmt(ip); dev != nil {
			return dev.Identity.Site
		}
	}
	return ""
}

// Do not attach an ARP reporter's VRF to an unrelated MAC port. Prefer the
// scopes that actually conflicted; multiple ports in one scope have no
// discriminator, so offer no automatic retry for that case.
func (d *diagnosticSnapshot) narrowerScopes(l located, current locationFilter) []locationFilter {
	seen := make(map[locationFilter]bool)
	add := func(site, scope, vrf string, vlan int) {
		f := current
		// An explicit catalog scope supplies its own site and VRF. A
		// reporter's default VRF spelling may conflict with that catalog.
		if f.scope == "" {
			f.site, f.scope, f.vrf = cmp.Or(f.site, site), scope, cmp.Or(f.vrf, vrf)
		}
		f.vlan = cmp.Or(f.vlan, vlan)
		seen[f] = true
	}
	switch {
	case len(l.Networks) > 1 || len(l.Subnets) > 1:
		for _, s := range l.Networks {
			for _, n := range l.Subnets {
				if s.ID == n.Scope {
					add(s.Site, s.ID, s.VRF, n.VLAN)
				}
			}
		}
	case len(l.Bindings) > 1 || len(l.Owners) > 0:
		for _, b := range l.Bindings {
			add(b.Site, "", cmp.Or(b.VRF, "default"), b.VLAN)
		}
		for _, owner := range l.Owners {
			add(d.siteOf(owner.Mgmt), "", cmp.Or(owner.VRF, "default"), 0)
		}
	default:
		for _, p := range l.Access {
			add(d.siteOf(p.Mgmt), "", "", p.VLAN)
		}
	}
	if len(seen) < 2 {
		return nil
	}
	delete(seen, current)
	var choices []locationFilter
	for f := range seen {
		choices = append(choices, f)
	}
	slices.SortFunc(choices, func(a, b locationFilter) int {
		return cmp.Or(strings.Compare(a.site, b.site), strings.Compare(a.scope, b.scope), strings.Compare(a.vrf, b.vrf), cmp.Compare(a.vlan, b.vlan))
	})
	return choices
}

// A path's two ends can belong to different sites. Resolve only the ambiguous
// end first, instead of silently applying its narrower filter to the other.
func choiceArgs(target string, f locationFilter, o diagnosticOptions) ([]string, map[string]any) {
	args := []string{"diag", target}
	params := map[string]any{"target": target}
	if o.Device {
		args = append(args, "--device")
		params["device"] = true
	}
	for _, item := range []struct{ key, value string }{
		{"site", f.site}, {"scope", f.scope}, {"vrf", f.vrf}, {"port", o.Port},
		{"symptom", o.Symptom}, {"compare", o.compare},
	} {
		if item.value != "" && !(item.key == "symptom" && item.value == "auto") {
			args = append(args, "--"+item.key, item.value)
			params[item.key] = item.value
		}
	}
	if f.vlan > 0 {
		args = append(args, "--vlan", strconv.Itoa(f.vlan))
		params["vlan"] = f.vlan
	}
	return args, params
}
