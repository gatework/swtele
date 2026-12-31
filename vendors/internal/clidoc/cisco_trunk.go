package clidoc

import (
	"strings"

	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
)

// Each row belongs to the port named on that line. Section order may vary,
// and a missing active set is distinct from an explicit "none".
type trunkPort struct {
	name                                  string
	native                                swtele.Opt[int]
	allowed, active, forwarding, disabled *set.Set[int]
}

var trunkHeaders = map[string]string{
	"port mode encapsulation status native vlan":                  "ios",
	"port native status port":                                     "nxos",
	"port vlans allowed on trunk":                                 "allowed",
	"port vlans allowed and active in management domain":          "active",
	"port vlans in spanning tree forwarding state and not pruned": "forwarding",
	"port stp forwarding":                                         "forwarding",
	"port vlans err-disabled on trunk":                            "disabled",
}

func (p *trunkPort) read(section string, fields []string) bool {
	if section == "ios" || section == "nxos" {
		switch {
		case section == "ios" && len(fields) == 5 && strings.EqualFold(fields[3], "trunking"):
			return p.setNative(fields[4])
		case section == "nxos" && len(fields) == 4 && strings.EqualFold(fields[2], "trunking"):
			return p.setNative(fields[1])
		default:
			return false
		}
	}
	if len(fields) != 2 {
		return false
	}
	var dst **set.Set[int]
	switch section {
	case "allowed":
		dst = &p.allowed
	case "active":
		dst = &p.active
	case "forwarding":
		dst = &p.forwarding
	case "disabled":
		dst = &p.disabled
	default:
		return false
	}
	list, ok := VLANList(fields[1])
	if !ok || *dst != nil {
		return false
	}
	*dst = list
	return true
}

func (p *trunkPort) setNative(text string) bool {
	if p.native.OK {
		return false
	}
	p.native = Int(text)
	return p.native.OK && p.native.V >= 1 && p.native.V <= 4094
}

func (p *trunkPort) apply(i *swtele.Interface) bool {
	if !p.native.OK || p.allowed == nil || p.active != nil && !p.active.IsSubset(*p.allowed) {
		return false
	}
	if p.forwarding != nil && (!p.forwarding.IsSubset(*p.allowed) || p.active != nil && !p.forwarding.IsSubset(*p.active)) {
		return false
	}
	if old := i.Switching; old != nil && (old.Mode != "" && old.Mode != swtele.ModeTrunk || old.PVID.OK && old.PVID != p.native) {
		return false
	}
	passing := p.active
	if p.forwarding != nil {
		passing = p.forwarding
	}
	if passing != nil && p.disabled != nil && passing.Overlaps(*p.disabled) {
		return false
	}
	i.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: p.native, Allowed: p.allowed, Passing: passing, Disabled: p.disabled}
	return true
}

// CiscoTrunk decodes an operational trunk table from a recorded output.
// The forwarding subset constrains carriage without establishing STP mode.
func (d *Doc) CiscoTrunk(port func(string) *swtele.Interface) {
	ports := map[string]*trunkPort{}
	var ordered []*trunkPort
	section, valid := "", true
	for _, l := range d.Lines {
		fields := strings.Fields(l.Text)
		text := strings.ToLower(strings.Join(fields, " "))
		switch {
		case text == "", Rule(text), section == "nxos" && text == "vlan channel":
		case trunkHeaders[text] != "":
			section = trunkHeaders[text]
		default:
			key := swtele.InterfaceKey(fields[0])
			if ports[key] == nil {
				ports[key] = &trunkPort{name: fields[0]}
				ordered = append(ordered, ports[key])
			}
			if !ports[key].read(section, fields) {
				valid = false
				continue
			}
		}
		d.Mark(l)
	}
	if !valid || len(ordered) == 0 {
		d.Issue(IssueMismatch, nil)
		return
	}
	for _, p := range ordered {
		if !p.apply(port(p.name)) {
			d.Issue(IssueMismatch, nil)
		}
	}
}
