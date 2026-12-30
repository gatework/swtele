package nxos

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

// Overlay reads an NX-OS running configuration into dev.Config.
func Overlay(ctx context.Context, dev *swtele.Device, text string, at time.Time) error {
	doc, err := config.Parse(ctx, text, profiles.Cisco(), parse.Limits{})
	if err != nil {
		return capture.ParseError("nxos: config", err)
	}
	c := &swtele.DeviceConfig{At: at.UTC(), Source: "backup", Ports: map[string]*swtele.PortConfig{}}
	var review clidoc.ConfigReview
	for n := range doc.Root().Children() {
		globalLine(&review, c, n, "")
	}
	review.Apply(dev, c)
	return nil
}

func globalLine(review *clidoc.ConfigReview, c *swtele.DeviceConfig, n *parse.Node, vrf string) {
	f := strings.Fields(n.Text())
	if len(f) == 0 {
		return
	}
	switch {
	case f[0] == "version" && len(f) > 1:
		c.Version = f[1]
	case f[0] == "hostname" && len(f) > 1:
		c.Hostname = f[1]
	case f[0] == "interface" && len(f) == 2:
		review.AddPort(c, n, f[1], portConfig(review, n))
	case f[0] == "vlan" && len(f) == 2:
		vlans(review, c, f[1], n)
	case len(f) == 3 && f[0] == "spanning-tree" && f[1] == "mode":
		c.STPMode = f[2]
	case f[0] == "spanning-tree" && len(f) >= 5 && f[1] == "vlan" && f[3] == "priority":
		c.STPPriority = clidoc.Int(f[4])
	case n.Text() == "spanning-tree port type edge bpduguard default":
		c.BPDUProtection = swtele.Some(true)
	case n.Text() == "feature lldp":
		c.LLDP = swtele.Some(true)
	case len(f) == 3 && f[0] == "vpc" && f[1] == "domain":
		c.VPCDomain = f[2]
	case len(f) == 3 && f[0] == "vrf" && f[1] == "context":
		for ch := range n.Children() {
			globalLine(review, c, ch, f[2])
		}
	case len(f) >= 4 && f[0] == "ip" && f[1] == "route":
		if p, err := netip.ParsePrefix(f[2]); err == nil {
			c.Static = append(c.Static, swtele.Route{VRF: vrf, Prefix: p, Proto: swtele.ProtoStatic, NextHops: f[3:4]})
		}
	}
}

func vlans(review *clidoc.ConfigReview, c *swtele.DeviceConfig, list string, n *parse.Node) {
	s, ok := vlanList(list)
	if !ok {
		review.Invalid(n, "config_invalid_vlan")
		return
	}
	name := ""
	for _, ch := range n.ChildrenWithPrefix("name") {
		name = strings.TrimSpace(strings.TrimPrefix(ch.Text(), "name"))
	}
	for r := range s.All() {
		for id := r.Min; id <= r.Max && id-r.Min < 4096; id++ {
			c.VLANs = append(c.VLANs, swtele.VLAN{ID: id, Name: name})
		}
	}
}

type portState struct {
	fields          clidoc.ConfigPort
	switchport      bool
	explicitAllowed bool
	allowed         set.Set[int]
}

func portConfig(review *clidoc.ConfigReview, n *parse.Node) *swtele.PortConfig {
	// The NX-OS default admin state depends on the release and on
	// "system default switchport shutdown"; the running configuration
	// omits it, so only an explicit line is known.
	p := &swtele.PortConfig{}
	ps := portState{allowed: set.New[int](set.Range[int]{Min: 1, Max: 4094})}
	for ch := range n.Children() {
		f := strings.Fields(ch.Text())
		switch {
		case len(f) == 0:
		case f[0] == "description":
			p.Desc = strings.TrimSpace(strings.TrimPrefix(ch.Text(), "description"))
		case ch.Text() == "shutdown":
			p.Shutdown = swtele.Some(true)
		case ch.Text() == "no shutdown":
			p.Shutdown = swtele.Some(false)
		case ch.Text() == "no switchport":
			p.Mode = swtele.ModeRouted
		case f[0] == "switchport":
			ps.switchportLine(review, ch, p, f[1:])
		case f[0] == "channel-group":
			if len(f) < 2 || !swtele.ValidAggregateName("port-channel"+f[1]) {
				review.Invalid(ch, "config_invalid_aggregate")
				continue
			}
			p.Aggregate = "port-channel" + f[1]
			p.LACP = swtele.Some(len(f) >= 4 && (f[3] == "active" || f[3] == "passive"))
		case len(f) == 3 && f[0] == "vrf" && f[1] == "member":
			p.VRF = f[2]
		case len(f) >= 3 && f[0] == "ip" && f[1] == "address":
			if pr, err := netip.ParsePrefix(f[2]); err == nil {
				p.Addresses = append(p.Addresses, pr)
			}
		case len(f) == 2 && f[0] == "mtu":
			p.MTU = clidoc.Int(f[1])
		case strings.HasPrefix(ch.Text(), "spanning-tree port type edge"):
			p.Edge = swtele.Some(true)
		case ch.Text() == "spanning-tree bpduguard enable":
			p.BPDUProtection = swtele.Some(true)
		case len(f) == 2 && f[0] == "vpc":
			p.VPC = f[1]
		}
	}
	ps.finishPort(p)
	ps.fields.Finish(p)
	return p
}

func (ps *portState) switchportLine(review *clidoc.ConfigReview, ch *parse.Node, p *swtele.PortConfig, args []string) {
	switch {
	case len(args) == 0:
		ps.switchport = true
	case args[0] == "mode":
		ps.fields.Mode(review, ch, p, args[1:], swtele.ModeAccess, swtele.ModeTrunk)
	case len(args) >= 2 && args[0] == "access" && args[1] == "vlan":
		ps.fields.PVID(review, ch, p, args[2:])
	case len(args) >= 3 && args[0] == "trunk" && args[1] == "native" && args[2] == "vlan":
		ps.fields.PVID(review, ch, p, args[3:])
	case len(args) >= 3 && args[0] == "trunk" && args[1] == "allowed" && args[2] == "vlan":
		ps.explicitAllowed = true
		var ok bool
		if ps.allowed, ok = allowedVLANs(ps.allowed, args[3:]); !ok {
			ps.fields.InvalidAllowed = true
			review.Invalid(ch, "config_invalid_allowed")
		}
	}
}

// finishPort applies the NX-OS defaults: VLAN 1 for access and native,
// every VLAN allowed on a trunk.
func (ps *portState) finishPort(p *swtele.PortConfig) {
	if ps.switchport && p.Mode == swtele.ModeUnknown && !ps.fields.InvalidMode {
		p.Mode = swtele.ModeAccess
		p.Defaulted = append(p.Defaulted, "mode")
	}
	if p.Mode == swtele.ModeTrunk && !ps.explicitAllowed {
		p.Defaulted = append(p.Defaulted, "allowed")
	}
	if (p.Mode == swtele.ModeAccess || p.Mode == swtele.ModeTrunk) && !p.PVID.OK && !ps.fields.InvalidPVID {
		p.PVID = swtele.Some(1)
		p.Defaulted = append(p.Defaulted, "pvid")
	}
	switch p.Mode {
	case swtele.ModeAccess:
		if p.PVID.OK {
			p.Allowed = new(set.New(set.Range[int]{Min: p.PVID.V, Max: p.PVID.V}))
		}
	case swtele.ModeTrunk:
		p.Allowed = &ps.allowed
	case swtele.ModeUnknown, swtele.ModeHybrid, swtele.ModeRouted:
	}
}

func vlanList(list string) (set.Set[int], bool) {
	if strings.Contains(list, "+") {
		return set.Set[int]{}, false
	}
	s, err := set.Parse[int](list)
	if err != nil || s.IsEmpty() {
		return set.Set[int]{}, false
	}
	for r := range s.All() {
		if r.Min < 1 || r.Max > 4094 {
			return set.Set[int]{}, false
		}
	}
	return s, true
}

// allowedVLANs distinguishes invalid input from an explicit empty VLAN set.
func allowedVLANs(cur set.Set[int], f []string) (set.Set[int], bool) {
	op := ""
	if len(f) > 0 && (f[0] == "add" || f[0] == "remove" || f[0] == "except") {
		op, f = f[0], f[1:]
	}
	// set.Parse accepts whitespace after commas but rejects missing commas.
	list := strings.Join(f, " ")
	var s set.Set[int]
	switch list {
	case "all":
		s = set.New(set.Range[int]{Min: 1, Max: 4094})
	case "none":
	default:
		var ok bool
		if s, ok = vlanList(list); !ok {
			return set.Set[int]{}, false
		}
	}
	switch op {
	case "add":
		return cur.Union(s), true
	case "remove":
		return cur.Difference(s), true
	case "except":
		return set.New(set.Range[int]{Min: 1, Max: 4094}).Difference(s), true
	}
	return s, true
}
