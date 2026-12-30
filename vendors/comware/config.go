package comware

import (
	"context"
	"math/bits"
	"net/netip"
	"strconv"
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

// Overlay reads a Comware configuration (display current-configuration)
// into dev.Config: the intent that drift checks compare with the runtime
// state. It never overwrites runtime facts.
func Overlay(ctx context.Context, dev *swtele.Device, text string, at time.Time) error {
	doc, err := config.Parse(ctx, text, profiles.Comware(), parse.Limits{})
	if err != nil {
		return capture.ParseError("comware: config", err)
	}
	c := &swtele.DeviceConfig{At: at.UTC(), Source: "backup", Ports: map[string]*swtele.PortConfig{}, IRFPriority: map[int]int{}}
	var review clidoc.ConfigReview
	for n := range doc.Root().Children() {
		globalLine(&review, c, n)
	}
	review.Apply(dev, c)
	return nil
}

func globalLine(review *clidoc.ConfigReview, c *swtele.DeviceConfig, n *parse.Node) {
	f := strings.Fields(n.Text())
	if len(f) == 0 {
		return
	}
	switch {
	case f[0] == "version" && len(f) > 1:
		c.Version = strings.TrimSuffix(strings.Join(f[1:], " "), ",")
	case f[0] == "sysname" && len(f) > 1:
		c.Hostname = f[1]
	case f[0] == "interface" && len(f) == 2:
		review.AddPort(c, n, f[1], portConfig(review, c, f[1], n))
	case f[0] == "vlan" && len(f) == 2:
		if id := clidoc.VLANID(f[1]); id.OK {
			v := swtele.VLAN{ID: id.V}
			for _, ch := range n.ChildrenWithPrefix("name") {
				v.Name = strings.TrimSpace(strings.TrimPrefix(ch.Text(), "name"))
			}
			c.VLANs = append(c.VLANs, v)
		} else {
			review.Invalid(n, "config_invalid_vlan")
		}
	case n.Text() == "stp global enable":
		c.STPEnabled = swtele.Some(true)
	case n.Text() == "undo stp global enable":
		c.STPEnabled = swtele.Some(false)
	case len(f) == 3 && f[0] == "stp" && f[1] == "mode":
		c.STPMode = f[2]
	case n.Text() == "stp bpdu-protection":
		c.BPDUProtection = swtele.Some(true)
	case f[0] == "stp" && len(f) >= 3 && f[len(f)-2] == "priority" && (len(f) == 3 || f[1] == "instance" && f[2] == "0"):
		c.STPPriority = clidoc.Int(f[len(f)-1])
	case n.Text() == "lldp global enable":
		c.LLDP = swtele.Some(true)
	case n.Text() == "undo lldp global enable":
		c.LLDP = swtele.Some(false)
	case len(f) == 5 && f[0] == "irf" && f[1] == "member" && f[3] == "priority":
		if id, p := clidoc.Int(f[2]), clidoc.Int(f[4]); id.OK && p.OK {
			c.IRFPriority[id.V] = p.V
		}
	case f[0] == "ip" && len(f) > 1 && f[1] == "route-static":
		if r, ok := staticRoute(f[2:]); ok {
			c.Static = append(c.Static, r)
		}
	}
}

// staticRoute reads "[vpn-instance V] dest mask|len nexthop|interface...".
func staticRoute(f []string) (swtele.Route, bool) {
	r := swtele.Route{Proto: swtele.ProtoStatic}
	if len(f) >= 2 && f[0] == "vpn-instance" {
		r.VRF, f = f[1], f[2:]
	}
	if len(f) < 3 {
		return r, false
	}
	p, ok := prefix(f[0], f[1])
	if !ok {
		return r, false
	}
	r.Prefix = p.Masked()
	for _, hop := range f[2:] {
		if strings.EqualFold(hop, "preference") || strings.EqualFold(hop, "tag") || strings.EqualFold(hop, "description") {
			break
		}
		r.NextHops = append(r.NextHops, hop)
	}
	return r, true
}

// prefix builds a prefix from an address and a dotted mask or a length.
func prefix(addr, mask string) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Prefix{}, false
	}
	if n, err := strconv.Atoi(mask); err == nil {
		p := netip.PrefixFrom(a, n)
		return p, p.IsValid()
	}
	m, err := netip.ParseAddr(mask)
	if err != nil || !a.Is4() || !m.Is4() {
		return netip.Prefix{}, false
	}
	ones := 0
	for _, b := range m.As4() {
		ones += bits.OnesCount8(b)
	}
	return netip.PrefixFrom(a, ones), netip.PrefixFrom(m, ones).Masked().Addr() == m
}

func portConfig(review *clidoc.ConfigReview, c *swtele.DeviceConfig, name string, n *parse.Node) *swtele.PortConfig {
	p := &swtele.PortConfig{}
	ps := &portState{trunk: set.New[int](set.Range[int]{Min: 1, Max: 1})} // Comware trunks permit VLAN 1 by default
	for ch := range n.Children() {
		portLine(review, c, name, p, ps, ch)
	}
	finishPort(name, p, ps)
	ps.fields.Finish(p)
	return p
}

// portState carries what an interface section accumulates.
type portState struct {
	fields          clidoc.ConfigPort
	explicitAllowed bool
	route           bool
	trunk           set.Set[int]
}

func portLine(review *clidoc.ConfigReview, c *swtele.DeviceConfig, name string, p *swtele.PortConfig, ps *portState, ch *parse.Node) {
	text := ch.Text()
	f := strings.Fields(text)
	switch {
	case len(f) == 0:
	case f[0] == "description":
		p.Desc = strings.TrimSpace(strings.TrimPrefix(text, "description"))
	case text == "shutdown":
		p.Shutdown = swtele.Some(true)
	case len(f) >= 2 && f[0] == "port" && f[1] == "link-mode":
		ps.linkMode(review, ch, f[2:])
	case text == "undo shutdown":
		p.Shutdown = swtele.Some(false)
	case len(f) >= 2 && f[0] == "port" && f[1] == "link-type":
		ps.fields.Mode(review, ch, p, f[2:], swtele.ModeAccess, swtele.ModeTrunk, swtele.ModeHybrid)
	case len(f) >= 3 && f[0] == "port" && f[1] == "access" && f[2] == "vlan":
		ps.fields.PVID(review, ch, p, f[3:])
	case len(f) >= 4 && f[0] == "port" && (f[1] == "trunk" || f[1] == "hybrid") && f[2] == "pvid" && f[3] == "vlan":
		ps.fields.PVID(review, ch, p, f[4:])
	case len(f) >= 4 && f[0] == "port" && f[1] == "trunk" && f[2] == "permit" && f[3] == "vlan":
		ps.vlans(review, ch, f[4:], false)
	case len(f) >= 5 && f[0] == "undo" && f[1] == "port" && f[2] == "trunk" && f[3] == "permit" && f[4] == "vlan":
		ps.vlans(review, ch, f[5:], true)
	case len(f) >= 3 && f[0] == "port" && f[1] == "hybrid" && f[2] == "vlan":
		var args []string
		if last := f[len(f)-1]; last == "tagged" || last == "untagged" {
			args = f[3 : len(f)-1]
		}
		ps.vlans(review, ch, args, false)
	case len(f) >= 4 && f[0] == "undo" && f[1] == "port" && f[2] == "hybrid" && f[3] == "vlan":
		ps.vlans(review, ch, f[4:], true)
	case len(f) >= 3 && f[0] == "port" && f[1] == "link-aggregation" && f[2] == "group":
		if len(f) != 4 || !swtele.ValidAggregateName("Bridge-Aggregation"+f[3]) {
			review.Invalid(ch, "config_invalid_aggregate")
		} else {
			p.Aggregate = "Bridge-Aggregation" + f[3]
		}
	case len(f) == 3 && f[0] == "link-aggregation" && f[1] == "mode":
		p.LACP = swtele.Some(f[2] == "dynamic")
	case len(f) == 4 && f[0] == "ip" && f[1] == "binding" && f[2] == "vpn-instance":
		p.VRF = f[3]
	case len(f) >= 4 && f[0] == "ip" && f[1] == "address":
		if pr, ok := prefix(f[2], f[3]); ok {
			p.Addresses = append(p.Addresses, pr)
		}
	case len(f) == 2 && f[0] == "mtu", len(f) == 3 && f[0] == "jumboframe" && f[1] == "enable":
		p.MTU = clidoc.Int(f[len(f)-1])
	case text == "stp edged-port" || text == "stp edged-port enable":
		p.Edge = swtele.Some(true)
	case text == "stp port bpdu-protection enable" || text == "stp bpdu-protection":
		p.BPDUProtection = swtele.Some(true)
	case len(f) >= 3 && f[0] == "mad" && f[1] == "bfd" && f[2] == "enable":
		c.MADBFD = append(c.MADBFD, name)
	}
}

func (ps *portState) linkMode(review *clidoc.ConfigReview, n *parse.Node, args []string) {
	if len(args) != 1 || args[0] != "route" && args[0] != "bridge" {
		ps.fields.InvalidMode = true
		review.Invalid(n, "config_invalid_mode")
		return
	}
	ps.route = args[0] == "route"
}

func finishPort(name string, p *swtele.PortConfig, ps *portState) {
	route, trunk := ps.route, ps.trunk
	if !p.Shutdown.OK {
		p.Defaulted = append(p.Defaulted, "admin")
		p.Shutdown = swtele.Some(false) // Comware ports are enabled unless shut down
	}
	kind := kindOf(name)
	physical := kind == swtele.KindPhysical || kind == swtele.KindAggregate
	switch {
	case route || strings.HasPrefix(swtele.InterfaceKey(name), "route-aggregation"):
		p.Mode = swtele.ModeRouted
		if p.Aggregate != "" {
			p.Aggregate = "Route-" + strings.TrimPrefix(p.Aggregate, "Bridge-")
		}
	case !physical:
	case p.Mode == swtele.ModeUnknown && !ps.fields.InvalidMode:
		p.Defaulted = append(p.Defaulted, "mode")
		p.Mode = swtele.ModeAccess
	}
	switch p.Mode {
	case swtele.ModeAccess:
		if !p.PVID.OK && !ps.fields.InvalidPVID {
			p.PVID = swtele.Some(1)
			p.Defaulted = append(p.Defaulted, "pvid")
		}
		p.Allowed = new(set.New(set.Range[int]{Min: p.PVID.V, Max: p.PVID.V}))
	case swtele.ModeTrunk, swtele.ModeHybrid:
		if !p.PVID.OK && !ps.fields.InvalidPVID {
			p.PVID = swtele.Some(1)
			p.Defaulted = append(p.Defaulted, "pvid")
		}
		if !ps.explicitAllowed {
			p.Defaulted = append(p.Defaulted, "allowed")
		}
		p.Allowed = &trunk
	case swtele.ModeUnknown, swtele.ModeRouted:
	}
}

func (ps *portState) vlans(review *clidoc.ConfigReview, n *parse.Node, args []string, remove bool) {
	ps.explicitAllowed = true
	v, ok := vlanWords(args)
	switch {
	case !ok:
		ps.fields.InvalidAllowed = true
		review.Invalid(n, "config_invalid_allowed")
	case remove:
		ps.trunk = ps.trunk.Difference(v)
	default:
		ps.trunk = ps.trunk.Union(v)
	}
}

// vlanWords rejects the entire statement if any item cannot be decoded.
func vlanWords(f []string) (set.Set[int], bool) {
	if len(f) == 1 && f[0] == "all" {
		return set.New(set.Range[int]{Min: 1, Max: 4094}), true
	}
	var out set.Builder[int]
	for i := 0; i < len(f); i++ {
		lo := clidoc.VLANID(f[i])
		hi := lo
		if i+2 < len(f) && f[i+1] == "to" {
			hi = clidoc.VLANID(f[i+2])
			i += 2
		}
		if !lo.OK || !hi.OK || hi.V < lo.V {
			return set.Set[int]{}, false
		}
		out.Add(lo.V, hi.V)
	}
	return out.Build(), len(f) > 0
}
