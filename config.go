package swtele

import (
	"net/netip"
	"regexp"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"
)

// PortConfig is the configured intent of an interface, kept apart from
// what the device reports so that drift between the two is visible.
type PortConfig struct {
	Desc string `json:"description,omitempty"`
	// Defaulted identifies values supplied by a known platform default.
	Defaulted []string `json:"defaulted,omitempty"`
	// Shutdown is known when the configuration states it (or the platform
	// default is certain).
	Shutdown Opt[bool] `json:"shutdown,omitzero"`
	Mode     PortMode  `json:"mode,omitempty"`
	PVID     Opt[int]  `json:"pvid,omitzero"`
	// Allowed is nil for unknown configuration. An explicit empty list is non-nil.
	Allowed *set.Set[int] `json:"allowed,omitempty"`
	// Aggregate is the configured aggregation group, as an aggregate
	// interface name.
	Aggregate string         `json:"aggregate,omitempty"`
	LACP      Opt[bool]      `json:"lacp,omitzero"`
	VRF       string         `json:"vrf,omitempty"`
	Addresses []netip.Prefix `json:"addresses,omitempty"`
	MTU       Opt[int]       `json:"mtu,omitzero"`
	// Edge is an STP edge (port fast) port.
	Edge Opt[bool] `json:"stp_edge,omitzero"`
	// BPDUProtection is per-port BPDU guard.
	BPDUProtection Opt[bool] `json:"bpdu_protection,omitzero"`
	VPC            string    `json:"vpc,omitempty"`
}

// ConfigurationBackup binds a private, content-addressed running configuration
// to the inventory identity and the completion time of its guarded read.
type ConfigurationBackup struct {
	At        time.Time       `json:"observed_at"`
	Digest    evidence.Digest `json:"sha256"`
	Bytes     int             `json:"bytes"`
	DeviceKey string          `json:"device_key"`
	Procedure evidence.Digest `json:"procedure_sha256"`
}

// DeviceConfig is the configured intent of a device.
type DeviceConfig struct {
	// At is the source time. TimeBasis distinguishes an observed backup from a file timestamp.
	At        time.Time `json:"at,omitzero"`
	TimeBasis string    `json:"time_basis,omitempty"`
	Source    string    `json:"source,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Version   string    `json:"version,omitempty"`
	VLANs     []VLAN    `json:"vlans,omitempty"`
	// STP global settings.
	STPEnabled     Opt[bool] `json:"stp_enabled,omitzero"`
	STPMode        string    `json:"stp_mode,omitempty"`
	STPPriority    Opt[int]  `json:"stp_priority,omitzero"`
	BPDUProtection Opt[bool] `json:"bpdu_protection,omitzero"`
	LLDP           Opt[bool] `json:"lldp,omitzero"`
	// IRF member priorities by member ID.
	IRFPriority map[int]int `json:"irf_priority,omitempty"`
	// MADBFD lists the interfaces with BFD MAD enabled.
	MADBFD    []string `json:"mad_bfd,omitempty"`
	VPCDomain string   `json:"vpc_domain,omitempty"`
	Static    []Route  `json:"static_routes,omitempty"`
	// Ports holds the configuration of each interface by name.
	Ports map[string]*PortConfig `json:"ports,omitempty"`
}

// PortIndex creates a read-only lookup for a pass over a device. A nil
// entry denotes a conflict. The exported Ports map may change between passes.
func (c *DeviceConfig) PortIndex() map[string]*PortConfig {
	if c == nil {
		return nil
	}
	index := make(map[string]*PortConfig, len(c.Ports))
	for name, p := range c.Ports {
		k := InterfaceKey(name)
		if _, exists := index[k]; exists {
			p = nil
		}
		index[k] = p
	}
	return index
}

// Port returns an unambiguous interface intent, accepting abbreviated names.
func (c *DeviceConfig) Port(name string) *PortConfig {
	if c == nil {
		return nil
	}
	key := InterfaceKey(name)
	var found *PortConfig
	for n, p := range c.Ports {
		if InterfaceKey(n) != key {
			continue
		}
		if found != nil || p == nil {
			return nil
		}
		found = p
	}
	return found
}

var aggregateName = regexp.MustCompile(`(?i)^(bridge-aggregation|route-aggregation|bagg|ragg|port-channel|po)[1-9][0-9]{0,8}$`)

// ValidAggregateName permits an absent membership or a numbered aggregation
// group from the platforms with intent decoders. Never project arbitrary text.
func ValidAggregateName(name string) bool { return name == "" || aggregateName.MatchString(name) }
