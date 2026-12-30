package swtele

import "cmp"

// PortIntent is the bounded operational subset of a port configuration.
// An omitted value is unknown. "none" records a known empty set or no group.
type PortIntent struct {
	Admin     State    `json:"admin,omitempty"`
	Mode      PortMode `json:"mode,omitempty"`
	PVID      int      `json:"pvid,omitempty"`
	Allowed   string   `json:"allowed,omitempty"`
	Aggregate string   `json:"aggregate,omitempty"`
	Defaulted []string `json:"defaulted,omitempty"`
}

// Intent projects only validated fields, including when reading old ledgers.
func (p *PortConfig) Intent() PortIntent {
	var v PortIntent
	if p == nil {
		return v
	}
	if down, known := p.Shutdown.Get(); known {
		v.Admin = StateUp
		if down {
			v.Admin = StateDown
		}
	}
	switch p.Mode {
	case ModeAccess, ModeTrunk, ModeHybrid, ModeRouted:
		v.Mode = p.Mode
	case ModeUnknown:
	}
	if id, ok := p.PVID.Get(); ok && id >= 1 && id <= 4094 {
		v.PVID = id
	}
	if a := p.Allowed; a != nil {
		lo, _ := a.Min()
		hi, _ := a.Max()
		if a.IsEmpty() || lo >= 1 && hi <= 4094 {
			v.Allowed = cmp.Or(a.Compact(), "none")
		}
	}
	if ValidAggregateName(p.Aggregate) {
		v.Aggregate = cmp.Or(InterfaceKey(p.Aggregate), "none")
	}
	for _, key := range p.Defaulted {
		if key == "admin" && v.Admin != "" || key == "mode" && v.Mode != "" || key == "pvid" && v.PVID != 0 || key == "allowed" && v.Allowed != "" {
			v.Defaulted = append(v.Defaulted, key)
		}
	}
	return v
}
