// Package overlay relates observations from fabric switches and wireless
// controllers within the scope in which each address was observed.
package overlay

import (
	"net/netip"
	"time"

	"github.com/gatework/netparse/observation"
)

// Kind identifies the observation source.
type Kind = observation.Kind

// Supported snapshot families.
const (
	Fabric   = observation.Fabric
	Wireless = observation.Wireless
)

type (
	// Evidence records device, dimension, time and coverage.
	Evidence = observation.Evidence
	// VTEP records the fabric tunnel endpoint.
	VTEP = observation.VTEP
	// VPCMember describes one active peer port channel.
	VPCMember = observation.VPCMember
	// Peer records the state of a remote endpoint.
	Peer = observation.Peer
	// AccessPoint describes an AP reported by its controller.
	AccessPoint = observation.AccessPoint
)

// Scope identifies an independently named network and optional tenant filters.
// A VLAN is local to a device. A fabric VNI identifies a bridge domain.
type Scope struct {
	Origin string `json:"origin,omitempty"`
	VRF    string `json:"vrf,omitempty"`
	VLAN   int    `json:"vlan,omitempty"`
	VNI    int    `json:"vni,omitempty"`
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

// Segment records a VNI's local VLAN or VRF and NVE state.
type Segment struct {
	Evidence
	Scope
	Layer string `json:"layer"`
	State string `json:"state,omitempty"`
}

// Snapshot combines multiple devices into a local network scope with typed facts and per-dimension coverage. At is the newest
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
