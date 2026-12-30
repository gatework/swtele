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

// A single response can feed both dimensions. Project only the requested
// measurements, keeping measured zeroes distinct from absent fields.
func measuredRows(ctx context.Context, d *swtele.Device, table string, add addModelRow) {
	for _, p := range d.Interfaces.All() {
		if ctx.Err() != nil {
			return
		}
		var row modelRow
		if table == "rates" {
			r := p.Rates
			row.InBPS, row.OutBPS = modelValue(r.InBps), modelValue(r.OutBps)
			row.InPPS, row.OutPPS = modelValue(r.InPps), modelValue(r.OutPps)
		} else {
			c := p.Counters
			row.CRC, row.Giants, row.Runts = modelValue(c.CRC), modelValue(c.Giants), modelValue(c.Runts)
			row.InputErrors, row.OutputErrors = modelValue(c.In.Errors), modelValue(c.Out.Errors)
			row.InDiscards, row.OutDiscards = modelValue(c.In.Discards), modelValue(c.Out.Discards)
			row.InputPackets, row.OutputPackets = modelValue(c.In.Packets), modelValue(c.Out.Packets)
		}
		if row == (modelRow{}) {
			continue
		}
		if table == "counters" {
			if age, ok := p.Counters.ClearAge().Get(); ok {
				row.SinceClearSeconds = new(age.Seconds())
			}
			row.NeverCleared = p.Counters.NeverCleared && !p.Counters.SinceClear.OK
		}
		if table == "rates" && p.Rates.Window > 0 {
			row.WindowSeconds = p.Rates.Window.Seconds()
		}
		row.Interface = p.Name
		add(row, p.Name != "")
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
	if swtele.ValidPortName(n.Port) {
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
	if p.Interface != "" && swtele.ValidPortName(p.Interface) {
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

// A peer selection never establishes system synchronization. Use a local
// ordinal in place of a server address, DNS name, VRF or source label.
func ntpRows(ctx context.Context, n swtele.NTPStatus, add addModelRow) {
	status := modelRow{
		ClientEnabled: modelValue(n.ClientEnabled), Stratum: modelValue(n.Stratum),
		OffsetMS: modelValue(n.OffsetMS),
	}
	switch n.State {
	case swtele.NTPSynchronized, swtele.NTPUnsynchronized, swtele.NTPDisabled:
		status.NTPState = n.State
	}
	if at, ok := n.LastUpdate.Get(); ok && !at.IsZero() {
		status.LastUpdate = new(at.UTC())
	}
	if status != (modelRow{}) {
		add(status, true)
	}
	for i, peer := range n.Peers {
		if ctx.Err() != nil {
			return
		}
		row := modelRow{
			PeerSelected: modelValue(peer.Selected), Stratum: modelValue(peer.Stratum),
			Reachable: modelValue(peer.Reachable), Requests: modelValue(peer.Requests),
			Responses: modelValue(peer.Responses), Updates: modelValue(peer.Updates),
		}
		valid := row != (modelRow{})
		row.Peer = i + 1
		add(row, valid)
	}
}

// Vendor sensor names, component IDs, models and raw status strings may
// contain arbitrary text. Only use positional labels within this sample.
func environmentRows(ctx context.Context, sys *swtele.System, add addModelRow) {
	for i, sensor := range sys.Sensors {
		if ctx.Err() != nil {
			return
		}
		add(modelRow{
			Component: "temperature", ComponentIndex: i + 1, Unit: sensor.Unit.String(),
			Temperature: modelValue(sensor.Value), Lower: modelValue(sensor.Lower),
			Warning: modelValue(sensor.Warning), Alarm: modelValue(sensor.Alarm), Shutdown: modelValue(sensor.Shutdown),
		}, sensor.Value.OK)
	}
	components := func(kind string, list []swtele.Component) {
		for i, c := range list {
			if ctx.Err() != nil {
				return
			}
			add(modelRow{Component: kind, ComponentIndex: i + 1, Unit: c.Unit.String(), ComponentOK: modelValue(c.OK)}, c.OK.OK)
		}
	}
	components("fan", sys.Fans)
	components("psu", sys.PSUs)
}
