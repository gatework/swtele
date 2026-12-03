package swtele

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// HostnameKey returns the case-insensitive system name, keeping its DNS
// domain and removing a trailing DNS root and a CDP serial suffix.
func HostnameKey(name string) string {
	name, _, _ = strings.Cut(strings.TrimSpace(name), "(")
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// Neighbor is a device seen on a local port through LLDP or CDP.
type Neighbor struct {
	LocalPort string `json:"local_port"`
	Protocol  string `json:"protocol"`
	// Protocols records corroborating advertisements for the same port pair.
	Protocols []string `json:"protocols,omitempty"`
	System    string   `json:"system,omitempty"`
	Port      string   `json:"port,omitempty"`
	PortDesc  string   `json:"port_description,omitempty"`
	ChassisID string   `json:"chassis_id,omitempty"`
	// ChassisMAC is ChassisID when it is a MAC address.
	ChassisMAC   MAC             `json:"chassis_mac,omitzero"`
	MgmtAddr     netip.Addr      `json:"mgmt_address,omitzero"`
	Platform     string          `json:"platform,omitempty"`
	SysDesc      string          `json:"system_description,omitempty"`
	Capabilities []string        `json:"capabilities,omitempty"`
	Power        AdvertisedPower `json:"advertised_power,omitzero"`
	PVID         Opt[int]        `json:"pvid,omitzero"`
}

// ObservedProtocols returns the discovery protocols recorded at this end.
func (n Neighbor) ObservedProtocols() []string {
	if len(n.Protocols) != 0 {
		return slices.Clone(n.Protocols)
	}
	if n.Protocol == "" {
		return nil
	}
	return []string{n.Protocol}
}

// WithProtocolsOf retains the protocols of another advertisement for the same two ports.
func (n Neighbor) WithProtocolsOf(other Neighbor) Neighbor {
	protocols := slices.Concat(n.ObservedProtocols(), other.ObservedProtocols())
	slices.Sort(protocols)
	if protocols = slices.Compact(protocols); len(protocols) > 1 {
		n.Protocols = protocols
	}
	return n
}

// AdvertisedPower records IEEE 802.3 LLDP power declarations in their reported units.
type AdvertisedPower struct {
	PSEState  string `json:"pse_state,omitempty"`
	PDState   string `json:"pd_state,omitempty"`
	Requested string `json:"requested,omitempty"`
	Allocated string `json:"allocated,omitempty"`
}

// LogEvent is one notable device log message.
type LogEvent struct {
	At       Opt[time.Time] `json:"at,omitzero"`
	Module   string         `json:"module"`
	Severity int            `json:"severity"`
	Mnemonic string         `json:"mnemonic"`
	// Interface is the port the message is about, when it names one.
	Interface string `json:"interface,omitempty"`
	Text      string `json:"text"`
}
