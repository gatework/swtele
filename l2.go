package swtele

import (
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/set"
)

// AggMode is the aggregation protocol.
type AggMode string

// Aggregation modes.
const (
	AggUnknown AggMode = ""
	AggStatic  AggMode = "static"
	AggLACP    AggMode = "lacp"
	AggPAgP    AggMode = "pagp"
)

// Aggregate is a link aggregation group.
type Aggregate struct {
	Name     string  `json:"name"`
	Mode     AggMode `json:"mode,omitempty"`
	Status   string  `json:"status,omitempty"` // Summary state, including the switching or routing layer.
	SystemID string  `json:"system_id,omitempty"`
	// MinLinks is the observed minimum number of active links, if supplied.
	MinLinks Opt[int]    `json:"min_links,omitzero"`
	Members  []AggMember `json:"members,omitempty"`
}

// ForwardingDown reports an explicit down or minimum-links failure in the
// observed port-channel summary. An absent summary is not a failure.
func (a *Aggregate) ForwardingDown() bool {
	switch a.Status {
	case "SD", "RD", "SM", "RM":
		return true
	default:
		return false
	}
}

// Routed reports a group explicitly advertised as a routed port-channel.
func (a *Aggregate) Routed() bool {
	return a.Status == "RU" || a.Status == "RD" || a.Status == "RM"
}

// Selected returns members selected by the switch, before protocol checks.
func (a *Aggregate) Selected() []AggMember {
	var out []AggMember
	for _, m := range a.Members {
		if m.Selected {
			out = append(out, m)
		}
	}
	return out
}

// AggMember is one member port of an aggregate.
type AggMember struct {
	Port     string `json:"port"`
	Selected bool   `json:"selected"`
	// Status is the device's own code (Comware S/U/I, NX-OS P/D/s...).
	Status    string `json:"status,omitempty"`
	Reference bool   `json:"reference,omitempty"`
	// Flags are the LACP actor and partner state letters.
	Flags        LACPFlags `json:"flags,omitempty"`
	PartnerFlags LACPFlags `json:"partner_flags,omitempty"`
	PartnerID    string    `json:"partner_system,omitempty"`
	LocalPort    string    `json:"local_port,omitempty"` // Actor port index in the LACP table.
	PartnerPort  string    `json:"partner_port,omitempty"`
}

// Operational reports selection confirmed by the physical port. The
// second result is false when the two tables disagree or are incomplete.
func (m AggMember) Operational(i *Interface, group string) (active, known bool) {
	switch {
	case i == nil || i.Kind != KindPhysical || i.Aggregate != "" && InterfaceKey(i.Aggregate) != InterfaceKey(group):
		return false, false
	case i.Admin == StateDown || i.DownCause == CauseAdmin || i.Protocol == StateDown:
		return false, !m.Selected
	case i.Admin != StateUp:
		return false, false
	case m.Selected:
		return i.Up(), i.Up()
	default:
		return false, i.Oper == StateDown || i.Up() && m.Status != ""
	}
}

// LACPAbnormal requires an explicit contradiction. Missing flags are not
// proof of health, but a summary-only platform cannot prove a failure.
func (m AggMember) LACPAbnormal() bool {
	return m.Flags != "" && !m.Flags.Healthy() || m.PartnerFlags != "" && !m.PartnerFlags.Healthy()
}

// LACPFlags are LACP state letters A-H in IEEE order: A activity, B timeout,
// C aggregation, D synchronization, E collecting, F distributing, G
// defaulted, H expired.
type LACPFlags string

// LACPNone is an observed all-zero state, distinct from no observation.
const LACPNone LACPFlags = "-"

// Healthy reports an actor or partner that is aggregated, in sync,
// collecting and distributing (CDEF), and not defaulted or expired.
// Activity and timeout policy are not forwarding bits.
func (f LACPFlags) Healthy() bool {
	for _, c := range "CDEF" {
		if !f.has(c) {
			return false
		}
	}
	return !f.has('G') && !f.has('H')
}

func (f LACPFlags) has(c rune) bool {
	for _, r := range f {
		if r == c {
			return true
		}
	}
	return false
}

// Bridging is the layer-2 state of a device.
type Bridging struct {
	VLANs []VLAN     `json:"vlans,omitempty"`
	MACs  []MACEntry `json:"macs,omitempty"`
	STP   STP        `json:"stp,omitzero"`
}

// VLAN is one configured VLAN.
type VLAN struct {
	ID   int    `json:"id"`
	Name string `json:"name,omitempty"`
}

// MACKind is how a MAC entry was learned.
type MACKind string

// MAC entry kinds.
const (
	MACDynamic MACKind = "dynamic"
	MACStatic  MACKind = "static"
	MACAuth    MACKind = "auth"
	MACBlocked MACKind = "blocked"
	MACRemote  MACKind = "remote"
	MACSystem  MACKind = "system"
	MACOther   MACKind = "other"
)

// MACEntry is one forwarding-table entry.
type MACEntry struct {
	MAC  MAC     `json:"mac"`
	VLAN int     `json:"vlan,omitempty"`
	Port string  `json:"port,omitempty"`
	Kind MACKind `json:"kind,omitempty"`
	// Remote is the VTEP an overlay entry was learned from.
	Remote netip.Addr `json:"remote,omitzero"`
}

// OnPort reports that the entry associates a unicast MAC with a local
// forwarding port.
func (e MACEntry) OnPort() bool {
	return e.Port != "" && !e.MAC.IsZero() && e.MAC[0]&1 == 0 &&
		e.Kind != MACRemote && e.Kind != MACSystem && e.Kind != MACBlocked
}

// STP is the spanning-tree state of a device.
type STP struct {
	// CollectedAt(DimSTP) is the oldest observation. With separate mapping
	// and state tables, the latest observation also bounds correlation.
	ObservedThrough time.Time     `json:"observed_through,omitzero"`
	Enabled         Opt[bool]     `json:"enabled,omitzero"`
	Mode            string        `json:"mode,omitempty"`
	Priority        Opt[int]      `json:"priority,omitzero"`
	BPDUProtection  Opt[bool]     `json:"bpdu_protection,omitzero"`
	RootBridge      string        `json:"root_bridge,omitempty"`
	Instances       []STPInstance `json:"instances,omitempty"`
	Ports           []STPPort     `json:"ports,omitempty"`
}

// IsZero reports that nothing is known about STP.
func (s STP) IsZero() bool {
	return s.ObservedThrough.IsZero() && !s.Enabled.OK && s.Mode == "" && !s.Priority.OK && !s.BPDUProtection.OK && s.RootBridge == "" && len(s.Instances) == 0 && len(s.Ports) == 0
}

// STPInstance binds an operational MST instance to its reported VLANs.
// Instance zero is explicit. Unlisted VLANs have no inferred mapping.
type STPInstance struct {
	ID    int          `json:"id"`
	VLANs set.Set[int] `json:"vlans"`
}

// STPPort is the spanning-tree state of one port.
type STPPort struct {
	Instance Opt[int]  `json:"instance,omitzero"`
	VLAN     Opt[int]  `json:"vlan,omitzero"`
	Port     string    `json:"port"`
	Role     string    `json:"role,omitempty"`
	State    string    `json:"state,omitempty"`
	Edge     Opt[bool] `json:"edge,omitzero"`
	Down     bool      `json:"down,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}
