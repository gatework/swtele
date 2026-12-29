// Package ledger assembles the devices of one observation batch into a
// fleet-wide ledger and indexes it: devices by address, name and MAC,
// endpoints by IP and MAC. Analyses (topology, location, checks) read a
// Ledger; it does no I/O.
package ledger

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

// Refreshed records the devices and dimensions a refresh renewed.
type Refreshed struct {
	Retired []string             `json:"retired,omitempty"`
	Hosts   []string             `json:"hosts"`
	Failed  []string             `json:"failed,omitempty"`
	Dims    []evidence.Dimension `json:"dims,omitempty"`
}

// ErrNoInput identifies an absent capture, independently of its backing store.
var ErrNoInput = errors.New("ledger: no capture for device")

// ErrNoDevice reports a query matching no recorded device.
var ErrNoDevice = errors.New("ledger: no such device")

// ErrNoBatch reports a ledger without the requested batch.
var ErrNoBatch = errors.New("ledger: no batch")

// ErrInconsistentLatest reports a conflict between the publication pointer and retained batches.
var ErrInconsistentLatest = errors.New("ledger: inconsistent LATEST and published batches")

// ErrMissingLatest distinguishes a lost pointer from a store with no publications.
var ErrMissingLatest = fmt.Errorf("%w: missing pointer", ErrInconsistentLatest)

// ErrRebuildRequired identifies a ledger that predates the indexed evidence contract.
var ErrRebuildRequired = errors.New("ledger: incompatible batch; rebuild with ledger build --snapshot ID")

// CollectionSource is the outcome of an inventory sync or external evidence source
// within this publication. Hosts contains the intersection requested from a producer.
type CollectionSource struct {
	DeviceKeys   map[string]string `json:"device_keys,omitempty"`
	CollectionID string            `json:"collection_id,omitempty"`
	Baseline     string            `json:"from_batch,omitempty"`
	HostFailures map[string]string `json:"host_failures,omitempty"`
	Name         string            `json:"name"`
	Kind         string            `json:"kind"`
	Status       string            `json:"status"`
	Reason       string            `json:"reason,omitempty"`
	Batch        string            `json:"batch,omitempty"`
	Hosts        []string          `json:"hosts,omitempty"`
	Failed       []string          `json:"failed_hosts,omitempty"`
}

// Manifest describes one stored batch.
type Manifest struct {
	// CollectionID links an online projection to its committed environment evidence.
	CollectionID string `json:"collection_id,omitempty"`
	// External holds the staged observation sidecar until the file store publishes it.
	External     []byte `json:"-"`
	Previous     string `json:"previous,omitempty"`
	ReplayedFrom string `json:"replayed_from,omitempty"`
	// LifecyclePolicy is nil for legacy batches and empty when explicitly disabled.
	LifecyclePolicy []byte          `json:"lifecycle_policy"`
	AssessPolicy    json.RawMessage `json:"assess_policy,omitempty"`
	ExternalDigest  evidence.Digest `json:"external_sha256,omitempty"`
	// ExternalSources maps each named source to the digest of its indexed snapshot.
	ExternalSources   map[string]evidence.Digest `json:"external_sources,omitempty"`
	CollectionSources []CollectionSource         `json:"collection_sources,omitempty"`
	TrunkLimit        int                        `json:"trunk_limit,omitempty"`
	ObservationSkew   time.Duration              `json:"observation_skew_ns,omitempty"`
	Schema            int                        `json:"schema"`
	Batch             string                     `json:"batch"`
	At                time.Time                  `json:"at"`
	Source            string                     `json:"source,omitempty"`
	// Totals summarize the fleet represented by the device index.
	Totals Totals `json:"summary"`
	// Parent is the batch a refresh derived this one from, and Refreshed
	// what the refresh collected again.
	SnapshotID       string                 `json:"snapshot_id,omitempty"`
	SourceHosts      []string               `json:"source_hosts,omitempty"` // exact input addresses of a scoped offline import
	Parent           string                 `json:"parent,omitempty"`
	Refreshed        *Refreshed             `json:"refreshed,omitempty"`
	Devices          []string               `json:"devices"`
	Index            map[string]DeviceIndex `json:"index"`
	ConfigSnapshotID string                 `json:"config_snapshot_id,omitempty"`
	Partial          []string               `json:"partial,omitempty"`
	Unsupported      []string               `json:"unsupported,omitempty"`
	// Unavailable retains the selection identity of members without a decoded observation.
	Unavailable map[string]device.Device `json:"unavailable,omitempty"`
	// ForwardingDigests bind each normalized routing table to this publication.
	ForwardingDigests map[string]evidence.Digest `json:"forwarding_sha256,omitempty"`
	// DeviceDigests bind each complete device file, including its address tables.
	DeviceDigests map[string]evidence.Digest `json:"devices_sha256,omitempty"`
	// Inputs identifies each device's decoder input without retaining device text.
	Inputs map[string]evidence.Digest `json:"inputs,omitempty"`
	// Receipts record this batch's device observations, including partial collection.
	Receipts      []cache.Receipt `json:"-"`
	ReceiptDigest evidence.Digest `json:"receipt_sha256,omitempty"`
	// Failed lists unresolved collection or decode failures.
	Failed []string `json:"failed,omitempty"`
}

// Ledger indexes one batch for concurrent reads. Constructors copy the
// device list and borrow its observations, including their nested data.
// Callers must treat input and returned devices as read-only while the
// ledger or any derived view is in use.
type Ledger struct {
	Batch   string
	At      time.Time
	devices []*swtele.Device

	byMgmt      map[netip.Addr]*swtele.Device
	identities  neighborIdentities
	scope       *neighborIdentities // complete fleet identity evidence for a restricted view
	arp         map[netip.Addr][]ARPRef
	arpMAC      map[swtele.MAC][]ARPRef
	macs        map[swtele.MAC][]MACRef
	addressView bool
	views       map[*swtele.Device]*swtele.Device
	ports       map[portKey]int // distinct local forwarding MACs per port
	router      map[*swtele.Device]bool
	// gateway are the devices other devices use as their default gateway.
	gateway map[*swtele.Device]bool
}

type portKey struct {
	dev  *swtele.Device
	port string // interface key
}

// ARPRef is one ARP entry and the device holding it.
type ARPRef struct {
	Device *swtele.Device
	Entry  swtele.ARPEntry
}

// MACRef is one forwarding entry and the device holding it.
type MACRef struct {
	Device *swtele.Device
	Entry  swtele.MACEntry
}

// New indexes devices observed in batch at at.
func New(batch string, at time.Time, devices []*swtele.Device) *Ledger {
	return newLedger(batch, at, devices, nil, nil)
}

// NewWithInventory indexes a runtime observation once, using the inventory
// to recognize managed neighbors outside the observed devices.
func NewWithInventory(batch string, at time.Time, devices []*swtele.Device, inventory []device.Device) *Ledger {
	l := indexIdentities(batch, at, devices)
	ids := l.identities.withInventory(inventory)
	l.scope = &ids
	l.indexObservations(nil)
	return l
}

func newLedger(batch string, at time.Time, devices []*swtele.Device, scope *neighborIdentities, index map[string]DeviceIndex) *Ledger {
	l := indexIdentities(batch, at, devices)
	l.scope = scope
	l.indexObservations(index)
	return l
}

func indexIdentities(batch string, at time.Time, devices []*swtele.Device) *Ledger {
	l := &Ledger{
		Batch: batch, At: at, devices: slices.Clone(devices),
		byMgmt: map[netip.Addr]*swtele.Device{}, identities: newNeighborIdentities(),
		arp: map[netip.Addr][]ARPRef{}, arpMAC: map[swtele.MAC][]ARPRef{}, macs: map[swtele.MAC][]MACRef{}, ports: map[portKey]int{},
		router: map[*swtele.Device]bool{}, gateway: map[*swtele.Device]bool{},
	}
	slices.SortFunc(l.devices, func(a, b *swtele.Device) int { return a.Identity.Mgmt.Compare(b.Identity.Mgmt) })
	for _, d := range l.devices {
		l.indexIdentity(d)
	}
	return l
}

// NewAddressView builds a ledger containing only the requested address rows,
// with the true distinct MAC counts of their ports in the full forwarding table.
func NewAddressView(batch string, at time.Time, devices []*swtele.Device, portCounts map[string]map[string]int) *Ledger {
	l := New(batch, at, devices)
	for _, d := range l.devices {
		for port, n := range portCounts[d.Identity.Mgmt.String()] {
			l.ports[portKey{d, port}] = n
		}
	}
	l.addressView = true
	return l
}

// ViewOf returns this ledger's view of an input device. An inferred model
// can give that observation a batch-local copy while its identity stays fixed.
func (l *Ledger) ViewOf(d *swtele.Device) *swtele.Device {
	if l == nil || len(l.views) == 0 {
		return d
	}
	if view := l.views[d]; view != nil {
		return view
	}
	return d
}

// DefaultGateway reports whether other devices route by default through d.
func (l *Ledger) DefaultGateway(d *swtele.Device) bool { return l.gateway[l.ViewOf(d)] }

// Router reports whether d routes for endpoints: it has at least two
// addressed layer-3 interfaces besides management and loopbacks, or other
// devices use one of its addresses as their default gateway. An access
// switch with only its management SVI is not one, although it holds ARP
// entries for its management subnet.
func (l *Ledger) Router(d *swtele.Device) bool { return l.router[l.ViewOf(d)] }

var modelLine = regexp.MustCompile(`^(?:H3C|HPE|Huawei|Ruijie|Cisco)\s+(\S+)$`)

func modelOf(n swtele.Neighbor) string {
	if n.Platform != "" {
		return strings.TrimPrefix(n.Platform, "cisco ")
	}
	for line := range strings.SplitSeq(n.SysDesc, "\n") {
		if m := modelLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			return m[1]
		}
	}
	return ""
}

// NameKey normalizes a host name for matching: lowercase, without a
// domain suffix or an appended serial ("SPN01.example.com", "spn01").
func NameKey(name string) string {
	short, _, _ := strings.Cut(swtele.HostnameKey(name), ".")
	return short
}

// Devices returns the devices in management-address order.
func (l *Ledger) Devices() []*swtele.Device { return slices.Clone(l.devices) }

// Len returns the number of devices.
func (l *Ledger) Len() int { return len(l.devices) }

// Device finds a device by management address, address on any of its
// interfaces, or host name.
func (l *Ledger) Device(query string) *swtele.Device {
	if a, err := netip.ParseAddr(strings.TrimSpace(query)); err == nil {
		return l.AddressOwner(a)
	}
	return l.identities.named(query).unique()
}

// ByMgmt returns the device managed at addr. An interface address alone does
// not identify the target of a collection or a previous observation.
func (l *Ledger) ByMgmt(addr netip.Addr) *swtele.Device {
	return l.byMgmt[addr.Unmap()]
}

// AddressOwner returns the management device or the unique owner of an interface address.
func (l *Ledger) AddressOwner(ip netip.Addr) *swtele.Device {
	if d := l.ByMgmt(ip); d != nil {
		return d
	}
	return l.identities.addresses[ip.Unmap()].unique()
}

// Remote resolves a neighbor from consistent chassis, system-name and
// routable address evidence. Shared claims alone cannot identify a device.
func (l *Ledger) Remote(n swtele.Neighbor) *swtele.Device {
	if l.scope == nil {
		return l.identities.remote(n)
	}
	d := l.scope.remote(n)
	if d == nil {
		return nil
	}
	if observed := l.AddressOwner(d.Identity.Mgmt); observed != nil && observed.Identity.Mgmt.Unmap() == d.Identity.Mgmt.Unmap() {
		return observed
	}
	return nil
}

// Owner returns the unique device owning mac, or nil for an endpoint or shared MAC.
func (l *Ledger) Owner(mac swtele.MAC) *swtele.Device { return l.identities.macs[mac].unique() }

// ARP returns every ARP entry for ip across the fleet.
func (l *Ledger) ARP(ip netip.Addr) []ARPRef { return slices.Clone(l.arp[ip.Unmap()]) }

// ARPByMAC returns every ARP entry resolving to mac.
func (l *Ledger) ARPByMAC(mac swtele.MAC) []ARPRef { return slices.Clone(l.arpMAC[mac]) }

// MACs returns every forwarding entry for mac across the fleet.
func (l *Ledger) MACs(mac swtele.MAC) []MACRef { return slices.Clone(l.macs[mac]) }

// PortMACs returns how many distinct local MACs d learned on port across VLANs.
func (l *Ledger) PortMACs(d *swtele.Device, port string) int {
	return l.ports[portKey{l.ViewOf(d), swtele.InterfaceKey(port)}]
}

// EntriesOn returns the forwarding entries d learned on port.
func (l *Ledger) EntriesOn(d *swtele.Device, port string) []swtele.MACEntry {
	k := swtele.InterfaceKey(port)
	var out []swtele.MACEntry
	for _, e := range d.L2.MACs {
		if swtele.InterfaceKey(e.Port) == k {
			out = append(out, e)
		}
	}
	return out
}

// Subnet returns the interfaces whose prefix contains ip: the gateways of
// its subnet.
func (l *Ledger) Subnet(ip netip.Addr) []Gateway {
	var out []Gateway
	for _, d := range l.devices {
		for _, i := range d.Interfaces.All() {
			for _, a := range i.Addresses {
				if a.Prefix.Bits() < a.Prefix.Addr().BitLen() && a.Prefix.Masked().Contains(ip) {
					out = append(out, Gateway{Device: d, Interface: i, Prefix: a.Prefix})
				}
			}
		}
	}
	return out
}

// Gateway is an interface whose subnet contains an address.
type Gateway struct {
	Device    *swtele.Device
	Interface *swtele.Interface
	Prefix    netip.Prefix
}

// Select returns the devices sel matches, in address order. Names match
// the inventory name and the hostname; without an inventory, role and
// site are empty and only addresses and names select.
func (l *Ledger) Select(sel device.Selector) []*swtele.Device {
	if sel.Empty() {
		return l.Devices()
	}
	var out []*swtele.Device
	for _, d := range l.devices {
		if d.Matches(sel, d.Identity) {
			out = append(out, d)
		}
	}
	return out
}

// Owners returns every device claiming a MAC, including shared gateway addresses.
func (l *Ledger) Owners(mac swtele.MAC) []*swtele.Device { return l.identities.macs[mac].devices() }

// AddressOwners returns all recorded devices claiming the IP.
func (l *Ledger) AddressOwners(ip netip.Addr) []*swtele.Device {
	return l.identities.addresses[ip.Unmap()].devices()
}

func (c claim) devices() []*swtele.Device {
	if c.first == nil {
		return nil
	}
	return append([]*swtele.Device{c.first}, c.other...)
}

// KnownNeighbor identifies an observed or inventoried neighbor outside the
// current view. A lone shared interface address also precludes claiming an
// unmanaged access port, but inconsistent identity attributes do not name a peer.
func (l *Ledger) KnownNeighbor(n swtele.Neighbor) bool {
	ids := l.identities
	if l.scope != nil {
		ids = *l.scope
	}
	if ids.remote(n) != nil {
		return true
	}
	if n.ChassisMAC.IsZero() && !n.MgmtAddr.IsGlobalUnicast() {
		name := swtele.HostnameKey(n.System)
		return !ids.qualified[name] && ids.names[name].first != nil
	}
	return n.System == "" && n.ChassisMAC.IsZero() && ids.addresses[n.MgmtAddr.Unmap()].first != nil
}

func (l *Ledger) findRouters() {
	for _, d := range l.devices {
		n := 0
		for _, i := range d.Interfaces.All() {
			if len(i.Addresses) > 0 && i.Kind != swtele.KindMgmt && i.Kind != swtele.KindLoopback && i.VRF != "management" {
				n++
			}
		}
		if n >= 2 {
			l.router[d] = true
		}
		if d.Config == nil {
			continue
		}
		for _, r := range d.Config.Static {
			if r.Prefix.Bits() != 0 {
				continue
			}
			for _, hop := range r.NextHops {
				if a, err := netip.ParseAddr(hop); err == nil {
					if gw := l.AddressOwner(a); gw != nil {
						l.router[gw], l.gateway[gw] = true, true
					}
				}
			}
		}
	}
}

// enrichModels fills the model of devices that did not report one from
// what their neighbors were told: the CDP platform, or the model line of
// an LLDP system description ("H3C S5130S-52S-EI").
func (l *Ledger) enrichModels(index map[string]DeviceIndex) {
	var learned map[*swtele.Device]string
	if index == nil {
		learned = l.neighborModels()
	}
	for i, d := range l.devices {
		if d.System.Model != "" && d.System.ModelFrom != "neighbor" {
			continue
		}
		model := learned[d]
		if index != nil {
			// Selective file reads retain the complete batch's inference.
			model = index[d.Identity.Mgmt.String()].LearnedModel
		}
		if d.System.Model == model && (model != "" || d.System.ModelFrom == "") {
			continue
		}
		view := *d
		view.System.Model, view.System.ModelFrom = model, ""
		if model != "" {
			view.System.ModelFrom = "neighbor"
		}
		l.devices[i] = &view
		if l.views == nil {
			l.views = make(map[*swtele.Device]*swtele.Device)
		}
		l.views[d] = &view
	}
	if len(l.views) > 0 {
		// Identity indexes must refer to the same device as ARP and FDB.
		clear(l.byMgmt)
		l.identities = newNeighborIdentities()
		for _, d := range l.devices {
			l.indexIdentity(d)
		}
	}
}

func (l *Ledger) neighborModels() map[*swtele.Device]string {
	models := map[*swtele.Device]string{}
	for _, d := range l.devices {
		for _, n := range d.Neighbors {
			if n.Platform == "" && n.SysDesc == "" {
				continue
			}
			r := l.Remote(n)
			if r != nil && r != d && models[r] == "" {
				models[r] = modelOf(n)
			}
		}
	}
	return models
}

func (l *Ledger) indexObservations(index map[string]DeviceIndex) {
	l.enrichModels(index)
	for _, d := range l.devices {
		l.indexTables(d)
	}
	l.findRouters()
}

func (l *Ledger) indexIdentity(d *swtele.Device) {
	if d.Identity.Mgmt.IsValid() {
		l.byMgmt[d.Identity.Mgmt.Unmap()] = d
		l.identities.addresses.add(d.Identity.Mgmt.Unmap(), d)
	}
	l.identities.addName(d.Identity.Name, d)
	l.identities.addName(d.System.Hostname, d)
	if d.Stack != nil && !d.Stack.MAC.IsZero() {
		l.identities.macs.add(d.Stack.MAC, d)
	}
	for _, i := range d.Interfaces.All() {
		if !i.MAC.IsZero() {
			l.identities.macs.add(i.MAC, d)
		}
		for _, a := range i.Addresses {
			ip := a.Prefix.Addr().Unmap()
			if !ip.IsValid() {
				continue
			}
			l.identities.addresses.add(ip, d)
		}
	}
}

func (l *Ledger) indexTables(d *swtele.Device) {
	for _, e := range d.L3.ARP {
		e.IP = e.IP.Unmap()
		ref := ARPRef{Device: d, Entry: e}
		l.arp[e.IP] = append(l.arp[e.IP], ref)
		if !e.MAC.IsZero() {
			l.arpMAC[e.MAC] = append(l.arpMAC[e.MAC], ref)
		}
	}
	type learnedMAC struct {
		port string
		mac  swtele.MAC
	}
	seen := map[learnedMAC]bool{}
	for _, e := range d.L2.MACs {
		l.macs[e.MAC] = append(l.macs[e.MAC], MACRef{Device: d, Entry: e})
		if !e.OnPort() {
			continue
		}
		key := learnedMAC{swtele.InterfaceKey(e.Port), e.MAC}
		if !seen[key] {
			seen[key] = true
			l.ports[portKey{d, key.port}]++
		}
	}
}

// MarshalDevice encodes the measured model shared by file and SQLite storage.
// A model inferred from another member belongs to the fleet view and is
// reconstructed by New, never captured as a measurement of this device.
func MarshalDevice(d *swtele.Device) ([]byte, error) {
	model := *d
	if model.System.ModelFrom == "neighbor" {
		model.System.Model, model.System.ModelFrom = "", ""
	}
	b, err := json.Marshal(&model)
	if err != nil {
		return nil, fmt.Errorf("ledger: encode device %s: %w", d.Identity.Mgmt, err)
	}
	return b, nil
}

// ForwardingDigest fingerprints the normalized tables and their original observation times.
func ForwardingDigest(d *swtele.Device) (evidence.Digest, error) {
	body, err := json.Marshal(d.L3.Forwarding)
	if err != nil {
		return "", fmt.Errorf("ledger: encode forwarding tables: %w", err)
	}
	return evidence.DigestOf(body), nil
}

// VerifyForwarding checks the device against its frozen routing-table receipt, when present.
func (m Manifest) VerifyForwarding(d *swtele.Device) error {
	host := d.Identity.Mgmt.String()
	if want := m.ForwardingDigests[host]; want != "" {
		got, err := ForwardingDigest(d)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("ledger: forwarding digest mismatch for %s in %s", host, m.Batch)
		}
	}
	return nil
}
