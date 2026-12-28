package swtele

import (
	"fmt"
	"time"
)

// Unit locates a CPU or board: an IRF member or chassis, a slot and a CPU.
// Zero fields are "not applicable".
type Unit struct {
	Chassis int `json:"chassis,omitempty"`
	Slot    int `json:"slot,omitempty"`
	CPU     int `json:"cpu,omitempty"`
}

// String formats the unit as "chassis/slot/cpu" without empty levels.
func (u Unit) String() string {
	if u.Chassis > 0 {
		return fmt.Sprintf("%d/%d/%d", u.Chassis, u.Slot, u.CPU)
	}
	return fmt.Sprintf("%d/%d", u.Slot, u.CPU)
}

// System is the platform of a device: identity, CPU, memory and
// environment.
type System struct {
	Hostname string `json:"hostname,omitempty"`
	Model    string `json:"model,omitempty"`
	// ModelFrom tells where Model comes from when the device did not
	// report it: "neighbor" when a neighbor's LLDP or CDP gave it.
	ModelFrom string             `json:"model_from,omitempty"`
	Version   string             `json:"version,omitempty"`
	Serial    string             `json:"serial,omitempty"`
	Uptime    Opt[time.Duration] `json:"uptime,omitzero"`
	// Clock is the device's own time when observed.
	Clock   Opt[time.Time] `json:"clock,omitzero"`
	NTP     NTPStatus      `json:"ntp,omitzero"`
	CPU     []CPULoad      `json:"cpu,omitempty"`
	Memory  []MemoryUsage  `json:"memory,omitempty"`
	Sensors []Sensor       `json:"sensors,omitempty"`
	Fans    []Component    `json:"fans,omitempty"`
	PSUs    []Component    `json:"psus,omitempty"`
	// InstalledMemory is the physical memory capacity of the chassis in bytes.
	InstalledMemory Opt[uint64] `json:"installed_memory,omitzero"`
	Modules         []Module    `json:"modules,omitempty"`
	Alarms          []Alarm     `json:"alarms,omitempty"`
}

// NTPStatus distinguishes the reported sync verdict from client configuration
// and peer selection. State is empty without an unambiguous verdict.
type NTPStatus struct {
	LastUpdate       Opt[time.Time] `json:"last_update,omitzero"`
	LastUpdateSource string         `json:"last_update_source,omitempty"`
	State            NTPState       `json:"state,omitempty"`
	ClientEnabled    Opt[bool]      `json:"client_enabled,omitzero"`
	Stratum          Opt[int]       `json:"stratum,omitzero"`
	Reference        string         `json:"reference,omitempty"`
	Peers            []NTPPeer      `json:"peers,omitempty"`
	// OffsetMS is the signed system clock offset in milliseconds.
	// Peer offsets and path delay are separate measurements.
	OffsetMS Opt[float64] `json:"offset_ms,omitzero"`
}

// NTPState is the device's explicit synchronization verdict.
type NTPState string

// Observed NTP states.
const (
	NTPSynchronized   NTPState = "synchronized"
	NTPUnsynchronized NTPState = "unsynchronized"
	NTPDisabled       NTPState = "disabled"
)

// NTPPeer is an observed time source. Selection alone does not prove synchronization.
type NTPPeer struct {
	Role      string      `json:"role,omitempty"`
	Requests  Opt[uint64] `json:"requests,omitzero"`
	Responses Opt[uint64] `json:"responses,omitzero"`
	Updates   Opt[uint64] `json:"updates,omitzero"`
	Address   string      `json:"address,omitempty"`
	Selected  Opt[bool]   `json:"selected,omitzero"`
	Stratum   Opt[int]    `json:"stratum,omitzero"`
	Reachable Opt[bool]   `json:"reachable,omitzero"`
	VRF       string      `json:"vrf,omitempty"`
}

// CPULoad is the utilization of one CPU, in percent.
type CPULoad struct {
	Unit Unit         `json:"unit"`
	Now  Opt[float64] `json:"now,omitzero"`  // last 5 seconds or current
	Min1 Opt[float64] `json:"min1,omitzero"` // last minute
	Min5 Opt[float64] `json:"min5,omitzero"` // last 5 minutes
}

// Utilization prefers a five-minute sample, then current utilization.
// A device reporting only a one-minute sample is still measurable.
func (c CPULoad) Utilization() (float64, bool) {
	for _, p := range [...]Opt[float64]{c.Min5, c.Now, c.Min1} {
		if p.OK && p.V >= 0 && p.V <= 100 {
			return p.V, true
		}
	}
	return 0, false
}

// MemoryUsage is the memory of one unit, in bytes.
type MemoryUsage struct {
	Unit  Unit        `json:"unit"`
	Total Opt[uint64] `json:"total,omitzero"`
	Used  Opt[uint64] `json:"used,omitzero"`
	Free  Opt[uint64] `json:"free,omitzero"`
	// FreeRatio is the device's own free percentage when it reports one;
	// it accounts for caches and is preferred over Free/Total.
	FreeRatio Opt[float64] `json:"free_ratio,omitzero"`
}

// UsedPercent returns the memory utilization in percent.
func (m MemoryUsage) UsedPercent() (float64, bool) {
	if r, ok := m.FreeRatio.Get(); ok && r >= 0 && r <= 100 {
		return 100 - r, true
	}
	if m.Total.OK && m.Total.V > 0 && m.Used.OK && m.Used.V <= m.Total.V {
		return float64(m.Used.V) * 100 / float64(m.Total.V), true
	}
	return 0, false
}

// Sensor is a temperature (°C) or other environmental reading.
type Sensor struct {
	Unit     Unit         `json:"unit"`
	Name     string       `json:"name"`
	Value    Opt[float64] `json:"value,omitzero"`
	Lower    Opt[float64] `json:"lower,omitzero"`
	Warning  Opt[float64] `json:"warning,omitzero"`
	Alarm    Opt[float64] `json:"alarm,omitzero"`
	Shutdown Opt[float64] `json:"shutdown,omitzero"`
}

// Component is a fan or power supply.
type Component struct {
	Unit   Unit   `json:"unit"`
	ID     string `json:"id"`
	Model  string `json:"model,omitempty"`
	Status string `json:"status,omitempty"`
	// OK is the vendor-independent verdict on Status.
	OK Opt[bool] `json:"ok,omitzero"`
}

// Module is one board in a chassis inventory.
type Module struct {
	Slot   int    `json:"slot"`
	Model  string `json:"model"`
	Status string `json:"status"`
	Serial string `json:"serial,omitempty"`
}

// Alarm is an alarm reported by the device. Some tables identify its
// location, others a sequence number and the time of the event.
type Alarm struct {
	Unit     Unit           `json:"unit,omitzero"`
	Sequence Opt[int]       `json:"sequence,omitzero"`
	Level    string         `json:"level"`
	At       Opt[time.Time] `json:"at,omitzero"`
	Text     string         `json:"text"`
}
