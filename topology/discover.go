package topology

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// Candidate is a network device that neighbors advertise but the ledger
// does not hold: a device to add to the inventory.
type Candidate struct {
	Name     string     `json:"name"`
	Mgmt     netip.Addr `json:"mgmt,omitzero"`
	Platform string     `json:"platform,omitempty"` // guessed transport platform key
	Model    string     `json:"model,omitempty"`
	// SeenBy lists the managed ports the candidate was heard on.
	SeenBy []End `json:"-"`
}

// platformHints map advertised platform or description text to a
// transport platform key, first match wins.
var platformHints = []struct{ text, platform string }{
	{"nx-os", "cisco_nxos"}, {"nexus", "cisco_nxos"}, {"n9k", "cisco_nxos"}, {"n5k", "cisco_nxos"}, {"n7k", "cisco_nxos"},
	{"ios-xe", "cisco_ios"}, {"cisco ios", "cisco_ios"}, {"catalyst", "cisco_ios"}, {"ws-c", "cisco_ios"},
	{"h3c", "h3c"}, {"comware", "h3c"}, {"hpe", "h3c"},
	{"huawei", "huawei"}, {"vrp", "huawei"},
	{"ruijie", "ruijie"}, {"juniper", "juniper"}, {"junos", "juniper"}, {"arista", "arista"},
	{"hillstone", "hillstone"}, {"stoneos", "hillstone"}, {"palo alto", "palo_alto"}, {"pan-os", "palo_alto"},
	{"fortigate", "fortinet"}, {"centec", "centec"},
}

func guessPlatform(n swtele.Neighbor) string {
	t := strings.ToLower(n.Platform + " " + n.SysDesc)
	for _, h := range platformHints {
		if strings.Contains(t, h.text) {
			return h.platform
		}
	}
	return ""
}

// Discovery uses the full DNS name when available. A short advertisement
// can identify a qualified name only if the address is unique fleet-wide.
func discoveryAliases(n swtele.Neighbor) (chassis, name, short string) {
	chassis = strings.TrimSpace(n.ChassisID)
	if !n.ChassisMAC.IsZero() {
		chassis = n.ChassisMAC.String()
	}
	if chassis != "" {
		chassis = "chassis:" + chassis
	}
	if full := swtele.HostnameKey(n.System); full != "" {
		name, short = "name:"+full, "short:"+ledger.NameKey(full)
	}
	return chassis, name, short
}

func discoveryKey(link Link, owners map[string]netip.Addr) string {
	n := link.Neighbor
	if n.MgmtAddr.IsValid() {
		return n.MgmtAddr.Unmap().String()
	}
	chassis, name, short := discoveryAliases(n)
	alias := cmp.Or(chassis, name)
	if chassis == "" && short != "" {
		if !strings.Contains(swtele.HostnameKey(n.System), ".") {
			alias = short
		} else if _, found := owners[name]; !found && owners["name:"+ledger.NameKey(n.System)].IsValid() {
			// An unqualified advertisement may stand for this name, but
			// only if no other address claims its short form.
			alias = short
		}
	}
	if addr, found := owners[alias]; found {
		if addr.IsValid() {
			return addr.String()
		}
		// Conflicting addresses leave only local evidence of this neighbor.
		return fmt.Sprintf("local:%q/%q/%q", link.A.Device.Identity.Mgmt, swtele.InterfaceKey(link.A.Port), alias)
	}
	return alias
}

// discoveryLinks indexes address ownership before resolving addressless sightings.
func (g *Graph) discoveryLinks(l *ledger.Ledger) ([]Link, map[string]netip.Addr) {
	var links []Link
	owners := map[string]netip.Addr{}
	for _, link := range g.Links {
		n := link.Neighbor
		if link.State != Unmanaged || unmanagedRole(n) != RoleInfra {
			continue
		}
		if n.MgmtAddr.IsValid() {
			addr := n.MgmtAddr.Unmap()
			if l.Device(addr.String()) != nil {
				continue
			}
			chassis, name, short := discoveryAliases(n)
			for _, k := range []string{chassis, name, short} {
				if k == "" {
					continue
				}
				if previous, ok := owners[k]; ok && previous != addr {
					owners[k] = netip.Addr{}
				} else {
					owners[k] = addr
				}
			}
		}
		links = append(links, link)
	}
	return links, owners
}

// Discover groups unmanaged infrastructure observations by management address.
// An addressless advertisement can join a known candidate through a unique alias.
func (g *Graph) Discover(l *ledger.Ledger) []Candidate {
	return g.DiscoverFrom(l, l.Devices())
}

// DiscoverFrom limits candidate details, port counts and ordering to the selected observers.
// The whole ledger still identifies known devices and ambiguous aliases.
func (g *Graph) DiscoverFrom(l *ledger.Ledger, observers []*swtele.Device) []Candidate {
	selected := make(map[*swtele.Device]bool, len(observers))
	for _, d := range observers {
		selected[l.ViewOf(d)] = true
	}
	links, owners := g.discoveryLinks(l)
	by := map[string]*Candidate{}
	var order []string
	for _, link := range links {
		if !selected[link.A.Device] {
			continue
		}
		n := link.Neighbor
		key := discoveryKey(link, owners)
		if key == "" {
			continue
		}
		c := by[key]
		if c == nil {
			addr, _ := netip.ParseAddr(key)
			c = &Candidate{Name: cmp.Or(n.System, n.ChassisID, key), Mgmt: addr}
			by[key] = c
			order = append(order, key)
		}
		c.Platform = cmp.Or(c.Platform, guessPlatform(n))
		c.Model = cmp.Or(c.Model, model(n))
		if !slices.ContainsFunc(c.SeenBy, func(e End) bool { return e.key() == link.A.key() }) {
			c.SeenBy = append(c.SeenBy, link.A)
		}
	}
	out := make([]Candidate, 0, len(order))
	for _, k := range order {
		out = append(out, *by[k])
	}
	slices.SortStableFunc(out, func(a, b Candidate) int {
		return cmp.Or(cmp.Compare(len(b.SeenBy), len(a.SeenBy)), strings.Compare(a.Name, b.Name))
	})
	return out
}

// model is the advertised hardware: the CDP platform, or a short LLDP
// description line.
func model(n swtele.Neighbor) string {
	if n.Platform != "" && !strings.Contains(n.Platform, " ") {
		return n.Platform
	}
	if p := strings.Fields(n.Platform); len(p) == 2 {
		return p[1] // "cisco WS-C3850-48T"
	}
	return ""
}
