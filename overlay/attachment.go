package overlay

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

type attachment struct {
	locate.Location
	Level          string
	ScopeAmbiguous bool
	Overlay        *Result
	Downstream     []locate.Location
}

// AttachmentLevel correlates a wired location with observations frozen for its batch.
func AttachmentLevel(wired *locate.Location, external *Result, downstream []locate.Location, skew time.Duration) (string, bool) {
	l := attachment{Location: *wired, Level: wired.WiredLevel(), Overlay: external, Downstream: downstream}
	if external != nil {
		l.ScopeAmbiguous = external.Ambiguous
		if len(external.Matches) > 0 {
			l.overlayLevel(external.Matches, skew)
		}
	}
	wired.MAC, wired.OUI = l.MAC, l.MAC.OUI()
	switch {
	case l.ScopeAmbiguous:
		return string(locate.Ambiguous), true
	case l.Level == "vpc":
		return l.Level, false
	case l.VPC != nil:
		return "vpc_candidate", false
	case l.Confidence == locate.Ambiguous:
		return string(locate.Ambiguous), false
	default:
		return l.Level, false
	}
}

func (l *attachment) overlayLevel(matches []Match, skew time.Duration) {
	level := "binding"
	if l.MAC.IsZero() && !slices.ContainsFunc(matches, func(m Match) bool { return m.MAC != matches[0].MAC }) {
		l.MAC, _ = swtele.ParseMAC(matches[0].MAC)
	}
	for _, m := range matches {
		if !l.MAC.IsZero() && l.MAC.String() != m.MAC || slices.ContainsFunc(l.Bindings, func(b locate.Binding) bool { return !sameNetwork(b.VRF, b.VLAN, m.Binding) }) {
			l.ScopeAmbiguous = true
		}
		switch {
		case m.Kind == Wireless && m.AP != "" && m.Status.Complete():
			confirmed, conflict := l.wirelessAttachment(m, skew)
			if confirmed {
				level = "wireless_ap"
			}
			l.ScopeAmbiguous = l.ScopeAmbiguous || conflict
		case level == "wireless_ap":
		case m.Status.Complete() && slices.ContainsFunc(m.Ports, func(p Binding) bool { return p.Status.Complete() }):
			level = "leaf_port"
		case m.Remote.IsValid() && level == "binding":
			level = "vtep"
		}
	}
	if l.Overlay.ConfirmsDualHoming(l.Location, skew) {
		level = "vpc"
	}
	if level != "wireless_ap" && level != "vpc" {
		level = l.downstreamLevel(level)
	}
	if l.Confidence == locate.Unknown || l.Confidence == locate.GatewayOnly || l.Confidence == locate.Candidate || level == "wireless_ap" || level == "vpc" {
		l.Level = level
	}
}

// A wired AP observation and a controller session describe one attachment only
// when their timestamps and the AP's wired identity agree.
func (l *attachment) wirelessAttachment(m Match, skew time.Duration) (confirmed, conflict bool) {
	p, ok := l.Attachment()
	if !ok {
		if len(l.Bindings) == 0 || skew <= 0 {
			return true, false
		}
		return slices.ContainsFunc(l.Bindings, func(b locate.Binding) bool {
			return b.MAC.String() == m.MAC && withinWindow(skew, m.At, b.ObservedAt)
		}), false
	}
	if !withinWindow(skew, m.At, p.ObservedAt, p.RoleObservedAt) ||
		len(l.Bindings) > 0 && !slices.ContainsFunc(l.Bindings, func(b locate.Binding) bool {
			return b.MAC.String() == m.MAC && withinWindow(skew, m.At, b.ObservedAt, p.ObservedAt, p.RoleObservedAt)
		}) {
		return false, false
	}
	peer, ok := l.AccessPeer()
	if ok && peer.Kind == locate.PeerAP {
		if peer.Owns(l.IP, l.MAC) {
			return false, false
		}
		for _, u := range m.APPorts {
			if !u.Status.Complete() || !withinWindow(skew, m.At, u.At, p.ObservedAt, p.RoleObservedAt) {
				continue
			}
			if u.Device.String() != p.Mgmt || swtele.InterfaceKey(u.Port) != swtele.InterfaceKey(p.Interface) {
				return false, true
			}
			// Several devices can sit behind one MAC-learning port. Link the
			// session to the advertised AP by its wired management IP or chassis.
			return slices.ContainsFunc(m.APs, func(ap AccessPoint) bool {
				mac, _ := swtele.ParseMAC(ap.MAC)
				return ap.Status.Complete() && withinWindow(skew, m.At, ap.At, u.At, p.ObservedAt, p.RoleObservedAt) &&
					peer.Owns(ap.IP, mac)
			}), false
		}
		return false, false
	}
	return len(p.Peers) <= 1, false
}

func withinWindow(skew time.Duration, times ...time.Time) bool {
	if skew <= 0 {
		return true
	}
	var w topology.Window
	for _, at := range times {
		var ok bool
		w, ok = w.Add(at, skew)
		if !ok {
			return false
		}
	}
	return true
}

// Parallel VTEP or leaf paths establish one attachment only if they converge.
func (l *attachment) downstreamLevel(fallback string) string {
	var host, port string
	level := fallback
	for _, d := range l.Downstream {
		p, ok := d.Attachment()
		if !ok {
			return fallback
		}
		key := swtele.InterfaceKey(p.Interface)
		if host != "" && (host != p.Mgmt || key != port) {
			return fallback
		}
		if direct, ok := l.Attachment(); ok && (p.Mgmt != direct.Mgmt || key != swtele.InterfaceKey(direct.Interface)) {
			l.ScopeAmbiguous = true
		}
		host, port = p.Mgmt, key
		level = string(d.Confidence)
	}
	return level
}

// Downstream follows the local leaf observations into the switching ledger.
func Downstream(result Result, l *ledger.Ledger, g *topology.Graph, opts locate.Options, skew time.Duration) []locate.Location {
	type key struct {
		host      netip.Addr
		port, mac string
		vlan      int
	}
	seen := map[key]bool{}
	var locations []locate.Location
	x := locate.New(l, g, opts)
	for _, m := range result.Matches {
		if !m.Status.Complete() {
			continue
		}
		for _, p := range m.Ports {
			k := key{p.Device, swtele.InterfaceKey(p.Port), p.MAC, p.VLAN}
			d := l.Device(p.Device.String())
			if d == nil || seen[k] || !p.Status.Complete() {
				continue
			}
			seen[k] = true
			mac, err := swtele.ParseMAC(p.MAC)
			if err != nil {
				continue
			}
			locations = append(locations, x.Downstream(d, p.Port, mac, p.VLAN, p.At, skew))
		}
	}
	return locations
}
