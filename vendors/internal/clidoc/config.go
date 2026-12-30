package clidoc

import (
	"slices"
	"strconv"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
)

// ConfigReview tracks conflicts and malformed recognized statements. Unknown
// features outside the decoder's scope do not affect the supported fields.
type ConfigReview struct {
	names  map[string]string
	issues []evidence.Issue
}

// Invalid retains no configuration text.
func (r *ConfigReview) Invalid(n *parse.Node, code string) {
	r.issues = append(r.issues, evidence.Issue{Code: code, Source: &evidence.SourceRef{Line: n.Line().Number}})
}

// AddPort rejects duplicate stanzas even when the two names spell one port
// differently. Keep the ambiguous key for historical comparisons.
func (r *ConfigReview) AddPort(c *swtele.DeviceConfig, n *parse.Node, name string, p *swtele.PortConfig) {
	if r.names == nil {
		r.names = make(map[string]string)
	}
	k := swtele.InterfaceKey(name)
	if old, ok := r.names[k]; ok {
		r.Invalid(n, "config_port_conflict")
		c.Ports[old], c.Ports[name] = nil, nil
		return
	}
	r.names[k] = name
	c.Ports[name] = p
}

// Apply records intent coverage separately from successful backup acquisition.
func (r *ConfigReview) Apply(d *swtele.Device, c *swtele.DeviceConfig) {
	status := evidence.StatusComplete
	if len(r.issues) > 0 {
		status = evidence.StatusPartial
	}
	d.Config = c
	d.Observe(swtele.DimConfig, status, r.issues...)
}

// VLANID parses a single usable VLAN number.
func VLANID(s string) swtele.Opt[int] {
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil || v < 1 || v > 4094 {
		return swtele.Opt[int]{}
	}
	return swtele.Some(int(v))
}

// ConfigPort records invalid fields until platform defaults have been applied.
type ConfigPort struct {
	InvalidMode, InvalidPVID, InvalidAllowed bool
}

// Mode accepts one of the switching modes understood by this vendor.
func (p *ConfigPort) Mode(r *ConfigReview, n *parse.Node, c *swtele.PortConfig, args []string, supported ...swtele.PortMode) {
	if len(args) != 1 || !slices.Contains(supported, swtele.PortMode(args[0])) {
		p.InvalidMode = true
		r.Invalid(n, "config_invalid_mode")
		return
	}
	c.Mode = swtele.PortMode(args[0])
}

// PVID consumes a single argument. A malformed argument is never a default.
func (p *ConfigPort) PVID(r *ConfigReview, n *parse.Node, c *swtele.PortConfig, args []string) {
	if len(args) == 1 {
		if id := VLANID(args[0]); id.OK {
			c.PVID = id
			return
		}
	}
	p.InvalidPVID = true
	r.Invalid(n, "config_invalid_pvid")
}

// Finish removes inferred values that depend on failed statements.
func (p *ConfigPort) Finish(c *swtele.PortConfig) {
	if p.InvalidMode {
		c.Mode = swtele.ModeUnknown
	}
	if p.InvalidMode || p.InvalidPVID {
		c.PVID = swtele.Opt[int]{}
	}
	if p.InvalidMode || p.InvalidAllowed || p.InvalidPVID && c.Mode == swtele.ModeAccess {
		c.Allowed = nil
	}
	c.Defaulted = slices.DeleteFunc(c.Defaulted, func(field string) bool {
		return field == "mode" && c.Mode == swtele.ModeUnknown ||
			field == "pvid" && !c.PVID.OK ||
			field == "allowed" && c.Allowed == nil
	})
}
