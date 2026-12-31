package swtele

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// Schema is the storage version for device observations and their batch index.
const Schema = 5

// Dimensions a device is observed in. Coverage records each one's status
// so that analyses skip what was not observed instead of reporting a
// false finding.
const (
	DimSystem         evidence.Dimension = "system"
	DimVersion        evidence.Dimension = "version"
	DimClock          evidence.Dimension = "clock"
	DimNTP            evidence.Dimension = "ntp"
	DimAccessSessions evidence.Dimension = "access_sessions"
	DimVRFs           evidence.Dimension = "vrfs"
	DimRouteSummary   evidence.Dimension = "route_summary"
	DimRoutePrefixes  evidence.Dimension = "route_prefixes"
	DimCPU            evidence.Dimension = "cpu"
	DimMemory         evidence.Dimension = "memory"
	DimAlarms         evidence.Dimension = "alarms"
	DimEnvironment    evidence.Dimension = "environment"
	DimInterfaces     evidence.Dimension = "interfaces"
	DimCounters       evidence.Dimension = "counters"
	DimRates          evidence.Dimension = "rates"
	DimAddresses      evidence.Dimension = "addresses"
	DimOptics         evidence.Dimension = "optics"
	DimOpticsInv      evidence.Dimension = "optics_inventory"
	DimAggregates     evidence.Dimension = "aggregates"
	DimStack          evidence.Dimension = "stack"
	DimMAD            evidence.Dimension = "mad"
	DimSTP            evidence.Dimension = "stp"
	DimNeighbors      evidence.Dimension = "neighbors"
	DimARP            evidence.Dimension = "arp"
	DimMAC            evidence.Dimension = "mac"
	DimForwarding     evidence.Dimension = "forwarding"
	DimRouteLookups   evidence.Dimension = "route_lookups"
	DimOSPF           evidence.Dimension = "ospf"
	DimBGP            evidence.Dimension = "bgp"
	DimFlap           evidence.Dimension = "flap"
	DimLogs           evidence.Dimension = "logs"
	DimConfig         evidence.Dimension = "config"
	DimConfigBackup   evidence.Dimension = "configuration_backup"
)

// Device is the runtime state of one device at one observation: the
// ledger entry.
type Device struct {
	// DetectedPlatform records the decoder inferred from commands when the inventory
	// supplied an unrecognized platform. Identity keeps the inventory spelling.
	DetectedPlatform string            `json:"detected_platform,omitempty"`
	Identity         device.Device     `json:"identity"`
	Observed         time.Time         `json:"observed"`
	Coverage         evidence.Coverage `json:"coverage"`
	System           System            `json:"system"`
	Stack            *Stack            `json:"stack,omitempty"`
	// AccessSessions is keyed by InterfaceKey. Absent ports have no observed sessions.
	AccessSessions map[string]AccessSummary `json:"access_sessions,omitempty"`
	Interfaces     Interfaces               `json:"interfaces"`
	Aggregates     []Aggregate              `json:"aggregates,omitempty"`
	L2             Bridging                 `json:"l2"`
	L3             Routing                  `json:"l3"`
	Neighbors      []Neighbor               `json:"neighbors,omitempty"`
	Logs           []LogEvent               `json:"logs,omitempty"`
	// Collected is when each dimension's outputs were recorded: the
	// oldest output feeding it. A refresh renews some dimensions only.
	Collected map[evidence.Dimension]time.Time `json:"collected,omitempty"`
	// Acquisition records the command plan and its outcomes for dimensions
	// observed online. Offline captures without a plan retain decoder coverage.
	Acquisition map[evidence.Dimension]cache.DimensionReceipt `json:"acquisition,omitempty"`
	Backup      *ConfigurationBackup                          `json:"configuration_backup,omitempty"`
	// Config is the configured intent, when a configuration was read.
	Config *DeviceConfig    `json:"config,omitempty"`
	Issues []evidence.Issue `json:"issues,omitempty"`
}

// New starts an observation with an independent copy of the inventory identity.
func New(identity device.Device, at time.Time) *Device {
	return &Device{Identity: identity.Clone(), Observed: at.UTC()}
}

// Name returns the best display name: the inventory name, else the
// hostname, else the management address.
func (d *Device) Name() string {
	switch {
	case d.Identity.Name != "":
		return d.Identity.Name
	case d.System.Hostname != "":
		return d.System.Hostname
	}
	return d.Identity.Mgmt.String()
}

// RunningVersion returns the software release from a usable version observation.
// Older ledgers can contain a configuration-derived System.Version without this evidence.
func (d *Device) RunningVersion() string {
	if d.Coverage.Status(DimVersion).Usable() {
		return d.System.Version
	}
	return ""
}

// ObservationKey identifies a stream of comparable samples across publications.
// It includes the normalized inventory ID, management address, platform and view.
func ObservationKey(id device.Device) string {
	return cache.DeviceKey(id, id.Labels["view"])
}

// SameObservation reports whether this device can supply evidence for id.
func (d *Device) SameObservation(id device.Device) bool {
	if d == nil {
		return false
	}
	// Exact matches are common when checking every dimension in a receipt.
	// Avoid normalizing labels and hashing identical key inputs repeatedly.
	a := &d.Identity
	if a.ID == id.ID && a.Mgmt == id.Mgmt && a.Platform == id.Platform && a.Labels["view"] == id.Labels["view"] {
		return true
	}
	return ObservationKey(*a) == ObservationKey(id)
}

// SameInventoryDevice reports whether an address and stable ID refer to this
// observation. Records written without an explicit ID use the management address.
func (d *Device) SameInventoryDevice(id device.Device) bool {
	if d == nil || d.Identity.Mgmt.Unmap() != id.Mgmt.Unmap() {
		return false
	}
	return cmp.Or(d.Identity.ID, d.Identity.Mgmt.Unmap().String()) == cmp.Or(id.ID, id.Mgmt.Unmap().String())
}

// PlatformKey identifies equivalent platform names in device filters.
// Platforms with different transports retain distinct keys even if they share a decoder.
func PlatformKey(platform string) string {
	switch strings.ToLower(platform) {
	case "cisco_nxos", "nxos":
		return "nxos"
	case "palo_alto", "panos":
		return "panos"
	case "stoneos", "hillstone":
		return "hillstone"
	case "radware", "alteon":
		return "alteon"
	default:
		return platform
	}
}

// SelectionIdentity fills missing inventory attributes from this device's recorded observations.
func (d *Device) SelectionIdentity(id device.Device) device.Device {
	if d == nil || id.Mgmt.IsValid() && !d.SameInventoryDevice(id) {
		return id
	}
	old := d.Identity
	id.ID = cmp.Or(id.ID, old.ID, old.Mgmt.String())
	if !id.Mgmt.IsValid() {
		id.Mgmt = old.Mgmt
	}
	id.Name = cmp.Or(id.Name, old.Name, d.System.Hostname)
	id.Platform = cmp.Or(id.Platform, old.Platform)
	id.Vendor = cmp.Or(id.Vendor, old.Vendor)
	id.Model = cmp.Or(id.Model, old.Model, d.System.Model)
	id.Site = cmp.Or(id.Site, old.Site)
	id.Role = cmp.Or(id.Role, old.Role)
	if len(old.Labels) > 0 {
		labels := maps.Clone(old.Labels)
		maps.Copy(labels, id.Labels)
		id.Labels = labels
	}
	return id
}

// Matches applies the same exclusion to the inventory name, observed hostname and backed-up hostname.
func (d *Device) Matches(sel device.Selector, id device.Device, aliases ...string) bool {
	if d == nil || id.Mgmt.IsValid() && !d.SameInventoryDevice(id) {
		return sel.MatchNames(id, aliases...)
	}
	var configured string
	if d.Config != nil {
		configured = d.Config.Hostname
	}
	names := append([]string{d.Identity.Name, d.System.Hostname, configured}, aliases...)
	return sel.MatchNames(d.SelectionIdentity(id), names...)
}

// Observe records the status of a dimension, keeping the worse one when
// several outputs feed it.
func (d *Device) Observe(dim evidence.Dimension, status evidence.Status, issues ...evidence.Issue) {
	if prev := d.Coverage.Status(dim); prev != "" && prev != evidence.StatusNotRequested {
		status = evidence.Worse(prev, status)
	}
	d.Coverage = d.Coverage.With(dim, status)
	d.Issues = append(d.Issues, issues...)
}

// Collect records that an output recorded at at fed dim, keeping the
// oldest time.
func (d *Device) Collect(dim evidence.Dimension, at time.Time) {
	if at.IsZero() {
		return
	}
	if d.Collected == nil {
		d.Collected = map[evidence.Dimension]time.Time{}
	}
	if old := d.Collected[dim]; dim == DimSTP && !old.IsZero() && !old.Equal(at) {
		latest := at
		if old.After(at) {
			latest = old
		}
		if latest.After(d.L2.STP.ObservedThrough) {
			d.L2.STP.ObservedThrough = latest.UTC()
		}
	}
	if old, ok := d.Collected[dim]; !ok || at.Before(old) {
		d.Collected[dim] = at.UTC()
	}
}

// ObserveAcquisition constrains decoded facts by the command evidence that
// supplied them. A missing or untimed response cannot acquire a decoder time.
func (d *Device) ObserveAcquisition(observation cache.DimensionReceipt) evidence.Status {
	dim := observation.Dimension
	if observation.Status == evidence.StatusUnsupported {
		return observation.Status
	}
	if d.Acquisition == nil {
		d.Acquisition = make(map[evidence.Dimension]cache.DimensionReceipt)
	}
	observation.Commands = slices.Clone(observation.Commands)
	d.Acquisition[dim] = observation
	status := evidence.Worse(d.Coverage.Status(dim), observation.Status)
	if status != d.Coverage.Status(dim) {
		d.Coverage = d.Coverage.With(dim, status)
	}
	if observation.ObservedAt.IsZero() {
		delete(d.Collected, dim)
	} else {
		d.Collect(dim, observation.ObservedAt)
	}
	return status
}

// CollectedAt returns the recorded dimension time, or zero when unknown.
func (d *Device) CollectedAt(dim evidence.Dimension) time.Time {
	if d == nil {
		return time.Time{}
	}
	return d.Collected[dim]
}

// SampleInterval returns the elapsed time between distinct observations of
// dim on the same inventory device, or zero when either time is unknown
// or the newer batch reuses old data.
func (d *Device) SampleInterval(previous *Device, dim evidence.Dimension) time.Duration {
	if previous == nil || !d.SameObservation(previous.Identity) {
		return 0
	}
	before, after := previous.CollectedAt(dim), d.CollectedAt(dim)
	if before.IsZero() || after.IsZero() || !after.After(before) {
		return 0
	}
	return after.Sub(before)
}

// Usable reports whether every dimension was observed completely or
// partially.
func (d *Device) Usable(dims ...evidence.Dimension) bool {
	for _, dim := range dims {
		if !d.Coverage.Status(dim).Usable() {
			return false
		}
	}
	return true
}

// Aggregate returns the aggregate named name, or nil.
func (d *Device) Aggregate(name string) *Aggregate {
	k := InterfaceKey(name)
	for i := range d.Aggregates {
		if InterfaceKey(d.Aggregates[i].Name) == k {
			return &d.Aggregates[i]
		}
	}
	return nil
}

// MarshalJSON encodes the table as a list in device order.
func (t Interfaces) MarshalJSON() ([]byte, error) {
	list := t.list
	if list == nil {
		list = []*Interface{}
	}
	b, err := json.Marshal(list)
	if err != nil {
		return nil, fmt.Errorf("swtele: encode interfaces: %w", err)
	}
	return b, nil
}

// UnmarshalJSON decodes a list and rebuilds the index.
func (t *Interfaces) UnmarshalJSON(b []byte) error {
	var list []*Interface
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("swtele: decode interfaces: %w", err)
	}
	var next Interfaces
	for n, i := range list {
		if i == nil || i.Key() == "" {
			return fmt.Errorf("swtele: missing interface name at index %d", n)
		}
		if next.Add(i) != i {
			return fmt.Errorf("swtele: duplicate interface key at index %d", n)
		}
	}
	*t = next
	return nil
}

// UpdateLookupCoverage reconciles the dimension with the per-address answers
// still represented in the device after a capture or a derived batch.
func (d *Device) UpdateLookupCoverage() {
	delete(d.Collected, DimRouteLookups)
	status := evidence.StatusComplete
	for _, o := range d.L3.Lookups {
		status = evidence.Worse(status, o.Coverage)
		d.Collect(DimRouteLookups, o.ObservedAt)
	}
	if len(d.L3.Lookups) == 0 {
		status = evidence.StatusNotRequested
	}
	d.Coverage = d.Coverage.With(DimRouteLookups, status)
}
