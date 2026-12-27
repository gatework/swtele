package operator

import (
	"cmp"
	"context"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

type addModelRow func(row modelRow, valid bool)
type scopeID func(vrf string) evidence.Digest

// Keep equal IPs in distinct routing domains distinguishable across pages and
// tables of the same member, without exposing the device's routing names.
func modelScopes(req replay.Request) scopeID {
	prefix := req.Ref.ID + "\x00" + req.DeviceKey + "\x00"
	ids := make(map[string]evidence.Digest)
	return func(vrf string) evidence.Digest {
		if id, ok := ids[vrf]; ok {
			return id
		}
		id := evidence.DigestString(prefix + vrf)
		ids[vrf] = id
		return id
	}
}

func modelValue[T any](v swtele.Opt[T]) *T {
	if !v.OK {
		return nil
	}
	return &v.V
}

// The release field can contain vendor prose. Publish only narrow, numeric
// release forms, never a banner, model, hostname or serial number.
var releaseToken = regexp.MustCompile(`^[0-9]{1,5}(?:\.[0-9]{1,5}){1,5}(?:\([0-9]{1,5}[a-z]?\))?(?:[a-z]|-[a-z]?[0-9]{1,5}| R[0-9]{1,5})?$`)

func systemRow(d *swtele.Device, dims map[evidence.Dimension]bool) (modelRow, bool) {
	row := modelRow{Platform: vendors.DriverPlatform(d.Identity.Platform)}
	if dims[swtele.DimSystem] {
		if uptime, ok := d.System.Uptime.Get(); ok && uptime >= 0 {
			row.Uptime = new(int64(uptime / time.Second))
		}
		row.InstalledMemory = modelValue(d.System.InstalledMemory)
	}
	if dims[swtele.DimVersion] && releaseToken.MatchString(d.RunningVersion()) {
		row.Version = d.RunningVersion()
	}
	return row, row.Platform != "" && (row.Uptime != nil || row.InstalledMemory != nil || row.Version != "")
}

func resourceRows(ctx context.Context, d *swtele.Device, dims map[evidence.Dimension]bool, add addModelRow) {
	if dims[swtele.DimCPU] {
		for _, cpu := range d.System.CPU {
			if ctx.Err() != nil {
				return
			}
			v, ok := cpu.Utilization()
			add(modelRow{Unit: cpu.Unit.String(), CPU: &v}, ok)
		}
	}
	if dims[swtele.DimMemory] {
		for _, m := range d.System.Memory {
			if ctx.Err() != nil {
				return
			}
			v, ok := m.UsedPercent()
			add(modelRow{Unit: m.Unit.String(), Memory: &v}, ok)
		}
	}
}

func opticsRows(ctx context.Context, d *swtele.Device, add addModelRow) {
	for _, port := range d.Interfaces.All() {
		if ctx.Err() != nil {
			return
		}
		x := port.Optics
		if x == nil {
			continue
		}
		row := modelRow{Interface: port.Name, Present: &x.Present, DOM: x.DOM, Temperature: modelValue(x.Temp.Value)}
		if len(x.Lanes) == 0 {
			add(row, port.Name != "")
		}
		for _, lane := range x.Lanes {
			if ctx.Err() != nil {
				return
			}
			row.Lane = lane.Index
			row.RX, row.TX = modelValue(lane.RxPower.Value), modelValue(lane.TxPower.Value)
			add(row, port.Name != "" && lane.Index > 0)
		}
	}
}

func neighborRow(n swtele.Neighbor) (modelRow, bool) {
	row := modelRow{Interface: n.LocalPort}
	switch {
	case n.Protocol == "lldp", strings.HasPrefix(n.Protocol, "lldp-"):
		row.Discovery = "lldp"
	case n.Protocol == "cdp":
		row.Discovery = "cdp"
	default:
		return modelRow{}, false
	}
	if validPort(n.Port) {
		row.RemotePort = n.Port
	}
	if swtele.RouteFamily(n.MgmtAddr) != "" {
		row.IP = n.MgmtAddr.String()
	}
	if !n.ChassisMAC.IsZero() {
		row.MAC = n.ChassisMAC.String()
	}
	return row, n.LocalPort != ""
}

func routeRows(ctx context.Context, d *swtele.Device, scope scopeID, add addModelRow) {
	for _, t := range d.L3.Forwarding {
		source := t.Source()
		id := scope(cmp.Or(t.VRF, "default"))
		for _, e := range t.Entries {
			if ctx.Err() != nil {
				return
			}
			valid := t.Coverage.Usable() && (source == "fib" || source == "rib") &&
				e.Prefix.IsValid() && e.Prefix == e.Prefix.Masked() && t.Family == swtele.RouteFamily(e.Prefix.Addr())
			row := modelRow{ScopeID: id, Family: t.Family, Prefix: e.Prefix.String(), Source: source,
				RouteSelected: modelValue(e.Selected), Installed: modelValue(e.Installed), Candidate: e.PendingSelection(), NextHops: new(len(e.NextHops))}
			switch proto := strings.ToLower(string(e.Protocol)); proto {
			case "local", "direct", "connected", "static", "ospf", "ospfv3", "bgp", "isis", "rip", "eigrp", "nhrp", "lisp":
				row.RoutingProtocol = swtele.Protocol(proto)
			case "":
			default:
				row.RoutingProtocol = "other"
			}
			add(row, valid)
		}
	}
}

func peerRow(p swtele.Peer, scope scopeID) (modelRow, bool) {
	table := p.Table()
	row := modelRow{ScopeID: scope(table.VRF), Family: table.Family, RoutingProtocol: p.Proto, Established: &p.Established, Prefixes: modelValue(p.Prefixes)}
	if p.Process != "" {
		row.ProcessID = evidence.DigestString(string(row.ScopeID) + "\x00" + string(p.Proto) + "\x00" + p.Process)
	}
	if p.Interface != "" && validPort(p.Interface) {
		row.Interface = p.Interface
	}
	if swtele.RouteFamily(p.Address) != "" {
		row.IP = p.Address.String()
	}
	if id, err := netip.ParseAddr(p.RouterID); err == nil && id.Is4() {
		row.RouterID = id.String()
	}
	valid := (row.IP != "" || row.RouterID != "") && p.Prefixes.Or(0) >= 0
	return row, valid && (row.Family == "" || row.Family == "ipv4" || row.Family == "ipv6")
}
