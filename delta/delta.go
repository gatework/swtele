// Package delta compares observed facts in two ledger batches and identifies
// the devices and dimensions for which either batch lacks evidence.
package delta

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/diff"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// Kind is what changed.
type Kind string

// Change kinds.
const (
	PortState     Kind = "port_state"
	PortSpeed     Kind = "port_speed"
	PortDesc      Kind = "port_description"
	OpticsSwapped Kind = "optics"
	Neighbor      Kind = "neighbor"
	Peer          Kind = "routing_peer"
	StackRole     Kind = "stack"
	Aggregate     Kind = "aggregate"
	ConfigPort    Kind = "config_port"
	VLAN          Kind = "vlan"
	Version       Kind = "version"
)

// Change is one difference between two batches.
type Change struct {
	Device string    `json:"device"`
	Mgmt   string    `json:"mgmt"`
	Kind   Kind      `json:"kind"`
	Op     diff.Kind `json:"op"`
	Key    string    `json:"key"`
	Before string    `json:"before,omitempty"`
	After  string    `json:"after,omitempty"`
	// ConfigPort changes retain the device stream and both source clocks.
	DeviceKey string    `json:"device_key,omitempty"`
	Port      string    `json:"port,omitempty"`
	Field     string    `json:"field,omitempty"`
	Added     string    `json:"added,omitempty"`
	Removed   string    `json:"removed,omitempty"`
	BeforeAt  time.Time `json:"before_at,omitzero"`
	AfterAt   time.Time `json:"after_at,omitzero"`
}

// Gap identifies the side and scope for which no comparison can be made.
type Gap struct {
	Mgmt      string             `json:"mgmt"`
	Batch     string             `json:"batch"`
	Dimension evidence.Dimension `json:"dimension,omitempty"`
	Reason    string             `json:"reason"`
	Kind      Kind               `json:"kind,omitempty"`
	Key       string             `json:"key,omitempty"`
}

// Affects reports whether this gap prevents comparison of the specified kind.
// Missing devices affect all comparisons, missing dimensions only their own.
func (g Gap) Affects(kind Kind) bool {
	if g.Kind != "" {
		return g.Kind == kind
	}
	return g.Dimension == "" || slices.Contains(dimensions[g.Dimension], kind)
}

// Comparison contains verified changes and the specific gaps in their evidence.
type Comparison struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Changes []Change `json:"changes"`
	Gaps    []Gap    `json:"not_comparable"`
}

var dimensions = map[evidence.Dimension][]Kind{
	swtele.DimVersion: {Version}, swtele.DimInterfaces: {PortState, PortDesc, PortSpeed}, swtele.DimOpticsInv: {OpticsSwapped},
	swtele.DimNeighbors: {Neighbor}, swtele.DimBGP: {Peer}, swtele.DimOSPF: {Peer}, swtele.DimStack: {StackRole}, swtele.DimAggregates: {Aggregate}, swtele.DimConfig: {VLAN, ConfigPort},
}

// Batch pairs a ledger with the acquisition that produced it.
type Batch struct {
	Ledger   *ledger.Ledger
	Manifest ledger.Manifest
}

// Compare reports verified changes on the selected hosts. Missing membership
// describes acquisition scope; it cannot establish a device removal.
func Compare(before, after Batch, kinds []Kind, hosts map[string]bool) Comparison {
	result := Comparison{From: before.Ledger.Batch, To: after.Ledger.Batch, Changes: []Change{}, Gaps: []Gap{}}
	if hosts == nil {
		hosts = map[string]bool{}
		for _, m := range []ledger.Manifest{before.Manifest, after.Manifest} {
			for _, h := range slices.Concat(m.Devices, m.SourceHosts, m.Failed, m.Unsupported) {
				hosts[h] = true
			}
		}
	}
	rounds := [2]ledger.Round{before.Manifest.Round(), after.Manifest.Round()}
	dims := slices.Sorted(maps.Keys(dimensions))
	if len(kinds) > 0 {
		dims = slices.DeleteFunc(dims, func(dim evidence.Dimension) bool {
			return !slices.ContainsFunc(dimensions[dim], func(k Kind) bool { return slices.Contains(kinds, k) })
		})
	}
	for _, h := range slices.Sorted(maps.Keys(hosts)) {
		ip, _ := netip.ParseAddr(h)
		result.compareHost(h, before.Ledger.ByMgmt(ip), after.Ledger.ByMgmt(ip), rounds, dims, kinds)
	}
	slices.SortFunc(result.Changes, func(a, b Change) int {
		return cmp.Or(cmp.Compare(a.Mgmt, b.Mgmt), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Key, b.Key))
	})
	return result
}

func (r *Comparison) compareHost(h string, prev, cur *swtele.Device, rounds [2]ledger.Round, dims []evidence.Dimension, kinds []Kind) {
	batches := [2]string{r.From, r.To}
	start := len(r.Gaps)
	for n, d := range [2]*swtele.Device{prev, cur} {
		reason := rounds[n].HostGap(h)
		if reason == "" && d == nil {
			reason = "missing_observation"
		}
		if reason != "" {
			r.Gaps = append(r.Gaps, Gap{Mgmt: h, Batch: batches[n], Reason: reason})
		}
	}
	if len(r.Gaps) > start {
		return
	}
	if !ledger.SameMember(prev.Identity, cur.Identity) {
		r.Gaps = append(r.Gaps, Gap{Mgmt: h, Batch: r.To, Reason: "identity_changed"})
		return
	}
	a, b := *prev, *cur
	compared := false
	for _, dim := range dims {
		left, right := rounds[0].Status(&a, dim), rounds[1].Status(&b, dim)
		a.Coverage, b.Coverage = a.Coverage.With(dim, left), b.Coverage.With(dim, right)
		if left.Complete() && right.Complete() {
			compared = true
			continue
		}
		if len(kinds) == 0 && left == evidence.StatusNotRequested && right == left {
			continue
		}
		if !left.Complete() {
			r.Gaps = append(r.Gaps, Gap{Mgmt: h, Batch: r.From, Dimension: dim, Reason: string(left)})
		}
		if !right.Complete() {
			r.Gaps = append(r.Gaps, Gap{Mgmt: h, Batch: r.To, Dimension: dim, Reason: string(right)})
		}
	}
	if !compared && len(r.Gaps) == start {
		r.Gaps = append(r.Gaps, Gap{Mgmt: h, Batch: r.To, Reason: "no_comparable_dimensions"})
	}
	r.compareFacts(&a, &b, kinds)
}

// Device returns the changes of one device between two observations.
func Device(prev, cur *swtele.Device) []Change {
	if prev == nil || !cur.SameObservation(prev.Identity) {
		return nil
	}
	var r Comparison
	r.compareFacts(prev, cur, nil)
	return r.Changes
}

func (r *Comparison) compareFacts(prev, cur *swtele.Device, kinds []Kind) {
	if (len(kinds) == 0 || slices.Contains(kinds, ConfigPort)) &&
		prev.Coverage.Status(swtele.DimConfig).Complete() && cur.Coverage.Status(swtele.DimConfig).Complete() {
		r.compareConfigPorts(prev, cur)
	}
	if len(kinds) == 1 && kinds[0] == ConfigPort {
		return
	}
	a, b := facts(prev, cur), facts(cur, prev)
	h := cur.Identity.Mgmt.String()
	r.missingSamples(a, b, h, r.From, kinds)
	r.missingSamples(b, a, h, r.To, kinds)
	for _, dl := range diff.Maps(a, b, func(x, y fact) bool { return x.comparable == y.comparable }) {
		if dl.Before.missing() != "" || dl.After.missing() != "" {
			continue
		}
		f := dl.After
		if dl.Kind == diff.KindRemoved {
			f = dl.Before
		}
		if len(kinds) == 0 || slices.Contains(kinds, f.kind) {
			r.Changes = append(r.Changes, Change{Device: cur.Name(), Mgmt: h, Kind: f.kind, Op: dl.Kind,
				Key: f.label, Before: dl.Before.value, After: dl.After.value})
		}
	}
}

func (r *Comparison) missingSamples(side, other map[string]fact, host, batch string, kinds []Kind) {
	start := len(r.Gaps)
	for key, f := range side {
		dim := f.missing()
		if dim == "" || (len(kinds) > 0 && !slices.Contains(kinds, f.kind)) {
			continue
		}
		// An unspecified diff need not enumerate fields neither side measured.
		if len(kinds) == 0 && other[key].value == "" {
			continue
		}
		r.Gaps = append(r.Gaps, Gap{Mgmt: host, Batch: batch, Kind: f.kind, Key: f.label, Dimension: dim, Reason: "missing_sample"})
	}
	slices.SortFunc(r.Gaps[start:], func(a, b Gap) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Key, b.Key)) })
}

type fact struct {
	kind       Kind
	label      string
	value      string
	comparable string
}

var measured = map[Kind]evidence.Dimension{
	PortState: swtele.DimInterfaces, PortSpeed: swtele.DimInterfaces, Version: swtele.DimVersion, OpticsSwapped: swtele.DimOpticsInv,
}

// missing distinguishes absent measurements from genuinely empty descriptions and VLAN names.
func (f fact) missing() evidence.Dimension {
	if f.value == "" {
		return measured[f.kind]
	}
	return ""
}

// facts flattens d into keyed facts, keeping only dimensions observed
// completely in both d and other.
func facts(d, other *swtele.Device) map[string]fact {
	ok := func(dim ...evidence.Dimension) bool {
		for _, x := range dim {
			if !d.Coverage.Status(x).Complete() || !other.Coverage.Status(x).Complete() {
				return false
			}
		}
		return true
	}
	out := map[string]fact{}
	putKey := func(kind Kind, key, label, value string) {
		out[string(kind)+"|"+key] = fact{kind: kind, label: label, value: value, comparable: value}
	}
	put := func(kind Kind, label, value string) {
		key := label
		if slices.Contains([]Kind{PortState, PortSpeed, PortDesc, OpticsSwapped}, kind) {
			key = swtele.InterfaceKey(label)
		}
		putKey(kind, key, label, value)
	}
	if ok(swtele.DimVersion) {
		put(Version, "software", d.RunningVersion())
	}
	if ok(swtele.DimInterfaces) {
		portFacts(d, other, put)
	}
	if ok(swtele.DimOpticsInv) {
		opticsFacts(d, other, put)
	}
	if ok(swtele.DimNeighbors) {
		for _, n := range d.Neighbors {
			remote := cmp.Or(n.System, n.ChassisID)
			key := swtele.InterfaceKey(n.LocalPort) + " → " + remote + " " + swtele.InterfaceKey(n.Port)
			putKey(Neighbor, key, n.LocalPort+" → "+remote+" "+n.Port, "present")
		}
	}
	peerFacts(d, other, ok, put)
	if ok(swtele.DimStack) && d.Stack != nil {
		for _, m := range d.Stack.Members {
			put(StackRole, fmt.Sprintf("member %d", m.ID), m.Role)
		}
	}
	if ok(swtele.DimAggregates) {
		aggregateFacts(d, out)
	}
	if ok(swtele.DimConfig) && d.Config != nil && other.Config != nil {
		for _, v := range d.Config.VLANs {
			put(VLAN, strconv.Itoa(v.ID), v.Name)
		}
	}
	return out
}

func portFacts(d, other *swtele.Device, put func(Kind, string, string)) {
	for _, i := range d.Interfaces.All() {
		if i.Kind != swtele.KindPhysical && i.Kind != swtele.KindAggregate {
			continue
		}
		put(PortState, i.Name, portState(i))
		p := other.Interfaces.Get(i.Name)
		if p != nil && speedObservable(i) && speedObservable(p) {
			speed := ""
			if s, has := i.Speed.Get(); has && i.Up() {
				speed = fmt.Sprintf("%d Mb/s", s/1_000_000)
			}
			put(PortSpeed, i.Name, speed)
		}
		if i.Desc != "" {
			put(PortDesc, i.Name, i.Desc)
		}
	}
}

func opticsFacts(d, other *swtele.Device, put func(Kind, string, string)) {
	for _, i := range d.Interfaces.All() {
		p := other.Interfaces.Get(i.Name)
		if p != nil && (i.Optics != nil || p.Optics != nil) {
			serial := ""
			if i.Optics != nil {
				serial = i.Optics.Inventory.Serial
			}
			put(OpticsSwapped, i.Name, serial)
		}
	}
}

func peerFacts(d, other *swtele.Device, ok func(...evidence.Dimension) bool, put func(Kind, string, string)) {
	for _, p := range d.L3.Peers {
		if dim := p.Dimension(); dim != "" && ok(dim) && other.L3.ObservedPeerTable(p) {
			t := p.Table()
			label := fmt.Sprintf("%s %s %s %s", t.Proto, t.VRF, t.Family, p.Address.Unmap())
			if t.Process != "" {
				label += " process=" + t.Process
			}
			if p.RouterID != "" {
				label += " router_id=" + p.RouterID
			}
			put(Peer, label, p.State)
		}
	}
}

func aggregateFacts(d *swtele.Device, out map[string]fact) {
	for _, a := range d.Aggregates {
		var names, keys []string
		for _, m := range a.Members {
			if m.Selected {
				names = append(names, m.Port)
				keys = append(keys, swtele.InterfaceKey(m.Port))
			}
		}
		slices.Sort(names)
		slices.Sort(keys)
		out[string(Aggregate)+"|"+swtele.InterfaceKey(a.Name)] = fact{kind: Aggregate, label: a.Name, value: strings.Join(names, ","), comparable: strings.Join(keys, ",")}
	}
}

func portState(i *swtele.Interface) string {
	if i.Admin == swtele.StateDown {
		return "admin-down"
	}
	return string(i.Oper)
}

// Negotiated speed is applicable to an up port. An unknown link state leaves
// a gap if the other side had a speed sample.
func speedObservable(i *swtele.Interface) bool {
	return i.Up() || portState(i) == ""
}
