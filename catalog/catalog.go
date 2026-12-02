// Package catalog describes operator-maintained topology and network boundaries.
package catalog

import (
	"errors"
	"net/netip"
	"slices"
	"time"
)

// ErrDeclaration identifies invalid network declaration changes.
var ErrDeclaration = errors.New("无效的网络声明")

// Validity is the interval during which an operator declaration applies.
type Validity struct {
	ValidFrom time.Time `json:"valid_from,omitzero"`
	ValidTo   time.Time `json:"valid_to,omitzero"`
}

// Node identifies an operator-declared point in a topology.
type Node struct {
	Validity
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind"`
	Scope    string `json:"scope,omitempty"`
	Mgmt     string `json:"mgmt,omitempty"`
	Provider string `json:"provider,omitempty"`
	Account  string `json:"account,omitempty"`
	Region   string `json:"region,omitempty"`
	VPC      string `json:"vpc,omitempty"`
}

// Link connects two catalog nodes. Ports are optional for logical links.
type Link struct {
	Validity
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	From          string `json:"from"`
	FromPort      string `json:"from_port,omitempty"`
	To            string `json:"to"`
	ToPort        string `json:"to_port,omitempty"`
	Scope         string `json:"scope,omitempty"`
	ScopeConflict bool   `json:"scope_conflict,omitempty"`
}

// CrossScope reports whether the declared relation can join independent networks.
func (l Link) CrossScope() bool {
	switch l.Kind {
	case "vpn", "leased-line", "cloud-interconnect", "interconnect":
		return true
	default:
		return false
	}
}

// ConflictsWithScopes checks the declared link against its endpoint scopes.
// An empty node scope means its network has not been assigned.
func (l Link) ConflictsWithScopes(from, to string) bool {
	if from != "" && to != "" && from != to {
		return !l.CrossScope() || l.Scope != "" && l.Scope != from && l.Scope != to
	}
	return l.Scope != "" && (from != "" && l.Scope != from || to != "" && l.Scope != to)
}

// Scope identifies one independently addressed network.
type Scope struct {
	Validity
	Site     string `json:"site,omitempty"`
	Fabric   string `json:"fabric,omitempty"`
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name,omitempty"`
	Provider string `json:"provider,omitempty"`
	Account  string `json:"account,omitempty"`
	Region   string `json:"region,omitempty"`
	VPC      string `json:"vpc,omitempty"`
	VRF      string `json:"vrf,omitempty"`
}

// Subnet assigns a CIDR prefix to a scope.
type Subnet struct {
	Validity
	Gateway   string `json:"gateway,omitempty"`
	Node      string `json:"node,omitempty"`
	Interface string `json:"interface,omitempty"`
	CloudID   string `json:"cloud_id,omitempty"`
	VLAN      int    `json:"vlan,omitempty"`
	VNI       int    `json:"vni,omitempty"`
	ID        string `json:"id"`
	Scope     string `json:"scope"`
	Name      string `json:"name,omitempty"`
	CIDR      string `json:"cidr"`
}

// Snapshot describes the manual network at one instant.
type Snapshot struct {
	Nodes   []Node   `json:"nodes"`
	Links   []Link   `json:"links"`
	Scopes  []Scope  `json:"scopes"`
	Subnets []Subnet `json:"subnets"`
}

// ParsePrefix canonicalizes a subnet in the same address family as an IP lookup.
func ParsePrefix(value string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(value)
	if err != nil {
		return p, err
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// Match returns the most specific matching subnets within each selected scope.
func (s Snapshot) Match(addr netip.Addr, scope string) []Subnet {
	best := map[string]int{}
	var out []Subnet
	for _, item := range s.Subnets {
		p, err := ParsePrefix(item.CIDR)
		if err != nil || scope != "" && scope != item.Scope || !p.Contains(addr.Unmap()) {
			continue
		}
		bits, ok := best[item.Scope]
		if ok && p.Bits() < bits {
			continue
		}
		if ok && p.Bits() > bits {
			out = slices.DeleteFunc(out, func(s Subnet) bool { return s.Scope == item.Scope })
		}
		best[item.Scope] = p.Bits()
		out = append(out, item)
	}
	return out
}

// FindSubnet resolves an ID, exact CIDR, or host address in the selected scope.
// Overlapping networks retain one longest-prefix match per scope.
func (s Snapshot) FindSubnet(value, scope string) []Subnet {
	var exact []Subnet
	prefix, err := ParsePrefix(value)
	for _, n := range s.Subnets {
		if scope != "" && n.Scope != scope {
			continue
		}
		if n.ID == value {
			return []Subnet{n}
		}
		if err == nil {
			if p, e := ParsePrefix(n.CIDR); e == nil && p == prefix {
				exact = append(exact, n)
			}
		}
	}
	if err == nil {
		return exact
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		return s.Match(addr, scope)
	}
	return nil
}
