package delta

import (
	"cmp"
	"maps"
	"slices"
	"strconv"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/diff"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// PortConfigChange is one verified intent change. VLAN sets use compact ranges
// and "none" for an explicit empty set. No raw configuration text is retained.
type PortConfigChange struct {
	Port    string `json:"port"`
	Field   string `json:"field"`
	Before  string `json:"before"`
	After   string `json:"after"`
	Added   string `json:"added,omitempty"`
	Removed string `json:"removed,omitempty"`
}

// ComparePorts compares the selected port, or all configured ports when port is
// empty. Callers constrain DimConfig coverage by the two ledger rounds first.
// Gap.Batch identifies the "from" or "to" side until bound to a ledger batch.
func ComparePorts(prev, cur *swtele.Device, port string) ([]PortConfigChange, []Gap) {
	var out portComparison
	switch {
	case cur != nil:
		out.host = cur.Identity.Mgmt.String()
	case prev != nil:
		out.host = prev.Identity.Mgmt.String()
	}
	if prev != nil && cur != nil && (!cur.SameObservation(prev.Identity) || changedHardware(prev, cur)) {
		out.gap("to", "", "identity_changed")
		return nil, out.gaps
	}
	out.checkConfig(prev, "from")
	out.checkConfig(cur, "to")
	if len(out.gaps) > 0 {
		return nil, out.gaps
	}
	if !cur.Config.At.After(prev.Config.At) {
		out.gap("to", "", "config_time_not_advanced")
		return nil, out.gaps
	}
	if (cur.Config.Source == ledger.ConfigSourceNative || cur.Config.Source == "backup") &&
		cur.Acquisition[swtele.DimConfigBackup].Source == cache.SourceReused {
		out.gap("to", "", "config_reused")
		return nil, out.gaps
	}
	a, b := prev.Config.PortIndex(), cur.Config.PortIndex()
	if port != "" {
		out.compare(swtele.InterfaceKey(port), a, b, true)
	} else {
		keys := slices.AppendSeq(make([]string, 0, len(a)+len(b)), maps.Keys(a))
		keys = slices.AppendSeq(keys, maps.Keys(b))
		slices.Sort(keys)
		for _, key := range slices.Compact(keys) {
			out.compare(key, a, b, false)
		}
	}
	return out.changes, out.gaps
}

// A witnessed serial change vetoes comparison even when the replacement
// retained the same inventory ID and address.
func changedHardware(before, after *swtele.Device) bool {
	return before.System.Serial != "" && after.System.Serial != "" && before.System.Serial != after.System.Serial &&
		before.Coverage.Complete(swtele.DimVersion) && after.Coverage.Complete(swtele.DimVersion)
}

type portComparison struct {
	host    string
	changes []PortConfigChange
	gaps    []Gap
}

func (c *portComparison) gap(side, key, reason string) {
	c.gaps = append(c.gaps, Gap{Mgmt: c.host, Batch: side, Dimension: swtele.DimConfig, Kind: ConfigPort, Key: key, Reason: reason})
}

func (c *portComparison) checkConfig(d *swtele.Device, side string) {
	if d == nil {
		c.gap(side, "", "missing_observation")
		return
	}
	status := d.Coverage.Status(swtele.DimConfig)
	switch {
	case !status.Complete():
		c.gap(side, "", string(status))
	case d.Config == nil:
		c.gap(side, "", "config_missing")
	case !ledger.ObservedConfig(d):
		c.gap(side, "", "config_time_unknown")
	}
}

func (c *portComparison) lookup(side, key string, ports map[string]*swtele.PortConfig) *swtele.PortConfig {
	p, ok := ports[key]
	switch {
	case !ok:
		c.gap(side, key, "config_port_missing")
	case p == nil:
		c.gap(side, key, "config_port_conflict")
	}
	return p
}

// Identical inputs need no projection in a bulk comparison. In particular,
// avoid formatting the same VLAN ranges twice on every unchanged port.
func samePortInputs(a, b *swtele.PortConfig) bool {
	return a.Shutdown == b.Shutdown && a.Mode == b.Mode && a.PVID == b.PVID && a.Aggregate == b.Aggregate &&
		(a.Allowed == b.Allowed || a.Allowed != nil && b.Allowed != nil && a.Allowed.Equal(*b.Allowed))
}

func (c *portComparison) compare(key string, a, b map[string]*swtele.PortConfig, selected bool) {
	if !swtele.ValidPortName(key) {
		// Unknown interface names may contain arbitrary device text.
		if _, ok := a[key]; ok {
			c.gap("from", "", "invalid_config_port")
		}
		if _, ok := b[key]; ok || selected {
			c.gap("to", "", "invalid_config_port")
		}
		return
	}
	left, right := c.lookup("from", key, a), c.lookup("to", key, b)
	if left == nil || right == nil || !selected && samePortInputs(left, right) {
		return
	}
	// Unspecified bulk comparisons need not enumerate unmodelled fields
	// on both sides of every port. A focused query reports missing evidence.
	compare := func(field, before, after string) {
		if before == "" || after == "" {
			if !selected && before == after {
				return
			}
			if before == "" {
				c.gap("from", key+" "+field, "missing_sample")
			}
			if after == "" {
				c.gap("to", key+" "+field, "missing_sample")
			}
		} else if before != after {
			x := PortConfigChange{Port: key, Field: field, Before: before, After: after}
			if field == "allowed" {
				x.Added = vlanText(right.Allowed.Difference(*left.Allowed))
				x.Removed = vlanText(left.Allowed.Difference(*right.Allowed))
			}
			c.changes = append(c.changes, x)
		}
	}
	x, y := left.Intent(), right.Intent()
	compare("admin", string(x.Admin), string(y.Admin))
	compare("mode", string(x.Mode), string(y.Mode))
	if x.Mode != swtele.ModeRouted && y.Mode != swtele.ModeRouted {
		compare("pvid", configPVID(x.PVID), configPVID(y.PVID))
		compare("allowed", x.Allowed, y.Allowed)
	}
	compare("aggregate", x.Aggregate, y.Aggregate)
}

func configPVID(id int) string {
	if id == 0 {
		return ""
	}
	return strconv.Itoa(id)
}

func vlanText(s set.Set[int]) string {
	return cmp.Or(s.Compact(), "none")
}

func (r *Comparison) compareConfigPorts(prev, cur *swtele.Device) {
	changes, gaps := ComparePorts(prev, cur, "")
	for _, g := range gaps {
		if g.Batch == "from" {
			g.Batch = r.From
		} else {
			g.Batch = r.To
		}
		r.Gaps = append(r.Gaps, g)
	}
	if len(changes) == 0 {
		return
	}
	deviceKey := swtele.ObservationKey(cur.Identity)
	for _, x := range changes {
		r.Changes = append(r.Changes, Change{Device: cur.Name(), Mgmt: cur.Identity.Mgmt.String(), Kind: ConfigPort, Op: diff.KindChanged, DeviceKey: deviceKey,
			Key: x.Port + " " + x.Field, Port: x.Port, Field: x.Field, Before: x.Before, After: x.After, Added: x.Added, Removed: x.Removed,
			BeforeAt: prev.Config.At.UTC(), AfterAt: cur.Config.At.UTC()})
	}
}
