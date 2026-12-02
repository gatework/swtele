// Package overlay relates observations from fabric switches and wireless
// controllers within the scope in which each address was observed.
package overlay

import (
	"net/netip"
	"time"

	"github.com/gatework/netops/evidence"
)

// Kind identifies the observation source.
type Kind string

// Supported snapshot families.
const (
	Fabric   Kind = "fabric"
	Wireless Kind = "wireless"
)

// Scope identifies an independently named network and optional tenant filters.
// A VLAN is local to a device. A fabric VNI identifies a bridge domain.
type Scope struct {
	Origin string `json:"origin,omitempty"`
	VRF    string `json:"vrf,omitempty"`
	VLAN   int    `json:"vlan,omitempty"`
	VNI    int    `json:"vni,omitempty"`
}

// Evidence identifies the device, dimension and original collection time.
type Evidence struct {
	Device    netip.Addr         `json:"device"`
	Dimension evidence.Dimension `json:"dimension"`
	Status    evidence.Status    `json:"status"`
	At        time.Time          `json:"at,omitzero"`
}

// Binding records one observed address association. Several IPs may share a MAC.
type Binding struct {
	Evidence
	Scope
	VNIAt    time.Time  `json:"vni_at,omitzero"`
	VRFAt    time.Time  `json:"vrf_at,omitzero"`
	MAC      string     `json:"mac"`
	IP       netip.Addr `json:"ip,omitzero"`
	Port     string     `json:"port,omitempty"`
	Remote   netip.Addr `json:"remote_vtep,omitzero"`
	Local    bool       `json:"local,omitempty"`
	Producer string     `json:"producer,omitempty"`
	Flags    string     `json:"flags,omitempty"`
	Sequence int        `json:"sequence,omitempty"`
	AP       string     `json:"ap,omitempty"`
	SSID     string     `json:"ssid,omitempty"`
	BSSID    string     `json:"bssid,omitempty"`
	Radio    int        `json:"radio,omitempty"`
}

// VTEP holds the VTEP addresses of a fabric device and its observed vPC state.
type VTEP struct {
	Evidence
	Primary netip.Addr  `json:"primary,omitzero"`
	Address netip.Addr  `json:"address,omitzero"`
	Domain  int         `json:"vpc_domain,omitempty"`
	PeerOK  bool        `json:"vpc_peer_up,omitempty"`
	VPCAt   time.Time   `json:"vpc_at,omitzero"`
	Members []VPCMember `json:"vpc_members,omitempty"`
}

// VPCMember is an active and consistent local port-channel in a vPC domain.
type VPCMember struct {
	ID   int    `json:"id"`
	Port string `json:"port"`
}

// Peer records the observed NVE state to a remote VTEP.
type Peer struct {
	Evidence
	Address netip.Addr `json:"address"`
	State   string     `json:"state"`
}

// Segment records a VNI's local VLAN or VRF and NVE state.
type Segment struct {
	Evidence
	Scope
	Layer string `json:"layer"`
	State string `json:"state,omitempty"`
}

// AccessPoint identifies an AP by its controller and name. Its wired address
// can be looked up separately in the switching ledger.
type AccessPoint struct {
	Evidence
	Name  string     `json:"name"`
	State string     `json:"state,omitempty"`
	IP    netip.Addr `json:"ip,omitzero"`
	MAC   string     `json:"mac,omitempty"`
}

// Snapshot contains typed facts and per-dimension coverage. At is the newest
// source timestamp. Every fact retains its own source timestamp.
type Snapshot struct {
	Kind     Kind          `json:"kind"`
	Origin   string        `json:"origin"`
	At       time.Time     `json:"at,omitzero"`
	Evidence []Evidence    `json:"evidence"`
	Bindings []Binding     `json:"bindings,omitempty"`
	VTEPs    []VTEP        `json:"vteps,omitempty"`
	Peers    []Peer        `json:"peers,omitempty"`
	Segments []Segment     `json:"segments,omitempty"`
	APs      []AccessPoint `json:"access_points,omitempty"`
}
