package swtele

import (
	"net/netip"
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
	System    string `json:"system,omitempty"`
	Port      string `json:"port,omitempty"`
	PortDesc  string `json:"port_description,omitempty"`
	ChassisID string `json:"chassis_id,omitempty"`
	// ChassisMAC is ChassisID when it is a MAC address.
	ChassisMAC   MAC             `json:"chassis_mac,omitzero"`
	MgmtAddr     netip.Addr      `json:"mgmt_address,omitzero"`
	Platform     string          `json:"platform,omitempty"`
	SysDesc      string          `json:"system_description,omitempty"`
	Capabilities []string        `json:"capabilities,omitempty"`
	Power        AdvertisedPower `json:"advertised_power,omitzero"`
	PVID         Opt[int]        `json:"pvid,omitzero"`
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
