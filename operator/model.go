package operator

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// modelRow contains only measured values, decoder enums and validated keys.
// Descriptions, VRF names, configuration and raw diagnostics stay private.
type modelRow struct {
	Interface         string            `json:"interface,omitempty"`
	Kind              swtele.Kind       `json:"kind,omitempty"`
	Admin             swtele.State      `json:"admin,omitempty"`
	Oper              swtele.State      `json:"oper,omitempty"`
	Protocol          swtele.State      `json:"protocol,omitempty"`
	Speed             *uint64           `json:"speed_bps,omitempty"`
	CRC               *uint64           `json:"crc,omitempty"`
	InputErrors       *uint64           `json:"input_errors,omitempty"`
	OutputErrors      *uint64           `json:"output_errors,omitempty"`
	InDiscards        *uint64           `json:"in_discards,omitempty"`
	OutDiscards       *uint64           `json:"out_discards,omitempty"`
	InputPackets      *uint64           `json:"input_packets,omitempty"`
	OutputPackets     *uint64           `json:"output_packets,omitempty"`
	Giants            *uint64           `json:"giants,omitempty"`
	Runts             *uint64           `json:"runts,omitempty"`
	InBPS             *float64          `json:"in_bps,omitempty"`
	OutBPS            *float64          `json:"out_bps,omitempty"`
	InPPS             *float64          `json:"in_pps,omitempty"`
	OutPPS            *float64          `json:"out_pps,omitempty"`
	SinceClearSeconds *float64          `json:"since_clear_seconds,omitempty"`
	NeverCleared      bool              `json:"never_cleared,omitempty"`
	WindowSeconds     float64           `json:"window_seconds,omitempty"`
	MTU               *int              `json:"mtu,omitempty"`
	Mode              swtele.AggMode    `json:"mode,omitempty"`
	Members           *int              `json:"members,omitempty"`
	Selected          *int              `json:"selected,omitempty"`
	VLAN              int               `json:"vlan,omitempty"`
	MAC               string            `json:"mac,omitempty"`
	Learning          swtele.MACKind    `json:"learning,omitempty"`
	RemoteVTEP        string            `json:"remote_vtep,omitempty"`
	IP                string            `json:"ip,omitempty"`
	RouterID          string            `json:"router_id,omitempty"`
	Incomplete        *bool             `json:"incomplete,omitempty"`
	ScopeID           evidence.Digest   `json:"scope_id,omitempty"`
	ProcessID         evidence.Digest   `json:"process_id,omitempty"`
	Platform          string            `json:"platform,omitempty"`
	Version           string            `json:"version,omitempty"`
	Uptime            *int64            `json:"uptime_seconds,omitempty"`
	InstalledMemory   *uint64           `json:"installed_memory_bytes,omitempty"`
	Unit              string            `json:"unit,omitempty"`
	CPU               *float64          `json:"cpu_percent,omitempty"`
	Memory            *float64          `json:"memory_percent,omitempty"`
	Clock             *time.Time        `json:"clock,omitempty"`
	NTPState          swtele.NTPState   `json:"ntp_state,omitempty"`
	ClientEnabled     *bool             `json:"client_enabled,omitempty"`
	Stratum           *int              `json:"stratum,omitempty"`
	OffsetMS          *float64          `json:"offset_ms,omitempty"`
	LastUpdate        *time.Time        `json:"last_update,omitempty"`
	Peer              int               `json:"peer,omitempty"`
	PeerSelected      *bool             `json:"peer_selected,omitempty"`
	Reachable         *bool             `json:"reachable,omitempty"`
	Requests          *uint64           `json:"requests,omitempty"`
	Responses         *uint64           `json:"responses,omitempty"`
	Updates           *uint64           `json:"updates,omitempty"`
	Component         string            `json:"component,omitempty"`
	ComponentIndex    int               `json:"component_index,omitempty"`
	ComponentOK       *bool             `json:"component_ok,omitempty"`
	Lower             *float64          `json:"lower_c,omitempty"`
	Warning           *float64          `json:"warning_c,omitempty"`
	Alarm             *float64          `json:"alarm_c,omitempty"`
	Shutdown          *float64          `json:"shutdown_c,omitempty"`
	Present           *bool             `json:"present,omitempty"`
	DOM               swtele.DOMSupport `json:"dom,omitempty"`
	Temperature       *float64          `json:"temperature_c,omitempty"`
	Lane              int               `json:"lane,omitempty"`
	RX                *float64          `json:"rx_dbm,omitempty"`
	TX                *float64          `json:"tx_dbm,omitempty"`
	Discovery         string            `json:"discovery_protocol,omitempty"`
	RemotePort        string            `json:"remote_interface,omitempty"`
	Family            string            `json:"family,omitempty"`
	Prefix            string            `json:"prefix,omitempty"`
	Source            string            `json:"route_source,omitempty"`
	RoutingProtocol   swtele.Protocol   `json:"routing_protocol,omitempty"`
	RouteSelected     *bool             `json:"route_selected,omitempty"`
	Installed         *bool             `json:"installed,omitempty"`
	Candidate         bool              `json:"candidate,omitempty"`
	NextHops          *int              `json:"next_hops,omitempty"`
	Established       *bool             `json:"established,omitempty"`
	Prefixes          *int              `json:"prefixes,omitempty"`
}

func modelOperation(s scope) op.Operation {
	return replay.Model("swtele", "从指定采集批次分页读取接口、错包和丢弃计数器、收发速率、聚合、MAC、ARP、系统、资源、设备时钟、NTP 同步与偏移、环境温度及风扇电源状态、光模块、邻居、路由或路由邻接。", s.environment, s.bound,
		workflow.ModelTables(), decodeModel)
}

func decodeModel(ctx context.Context, req replay.Request) (replay.Page[modelRow], error) {
	var page replay.Page[modelRow]
	if err := ctx.Err(); err != nil {
		return page, err
	}
	dimensions := workflow.ModelDimensions(req.Table)
	if len(dimensions) == 0 {
		return page, op.ErrArguments
	}
	if swtele.ObservationKey(req.Member.Device) != req.DeviceKey || ledger.IdentityConflict(req.Member.Receipt) || ledger.CaptureConflict(req.Member.Capture) {
		page.Gaps = []string{"identity_mismatch"}
		return page, nil
	}
	id := req.Member.Device
	if vendors.DriverPlatform(id.Platform) == "" {
		page.Gaps = []string{"unsupported_platform"}
		return page, nil
	}
	commands, dims, partial := modelPlan(req, dimensions)
	if len(commands) == 0 {
		page.Gaps = []string{"table_unavailable"}
		return page, nil
	}
	raw, ids, gaps := req.Select(commands)
	page.Gaps = gaps
	if len(raw.Outputs) == 0 {
		return page, ctx.Err()
	}
	accepted := make([]bool, len(ids))
	d, err := vendors.Decode(ctx, id, raw, vendors.Options{OnOutput: func(r vendors.OutputReport) {
		accepted[r.Index] = r.Status.Usable()
	}})
	if err != nil {
		page.Gaps = append(page.Gaps, cmp.Or(string(capture.ParseFailure(err)), "decode_failed"))
		return page, ctx.Err()
	}
	for dim := range dims {
		status := d.Coverage.Status(dim)
		partial = partial || !status.Complete()
		if !status.Usable() {
			delete(dims, dim)
		}
	}
	if len(dims) == 0 {
		page.Gaps = append(page.Gaps, "table_unavailable")
		return page, nil
	}
	for i, o := range raw.Outputs {
		if accepted[i] && slices.ContainsFunc(vendors.CommandDimensions(id.Platform, o.Command), func(dim evidence.Dimension) bool { return dims[dim] }) {
			page.Evidence = append(page.Evidence, ids[i])
		}
	}
	if partial {
		page.Gaps = append(page.Gaps, "table_partial")
	}
	if err := projectDevice(ctx, d, dims, req, &page); err != nil {
		return replay.Page[modelRow]{}, err
	}
	return page, nil
}

// A command may measure multiple resources. Decode it once and publish
// only dimensions independently admitted by the receipt.
func modelPlan(req replay.Request, dimensions []evidence.Dimension) ([]string, map[evidence.Dimension]bool, bool) {
	var commands []string
	dims := make(map[evidence.Dimension]bool)
	partial := false
	seen := make(map[string]bool)
	for _, dim := range dimensions {
		cmds, status := modelCommands(req.Member.Device.Platform, dim, req.Member.Receipt)
		if status == evidence.StatusUnset {
			continue
		}
		partial = partial || !status.Complete() || len(cmds) == 0
		if !status.Usable() || len(cmds) == 0 {
			continue
		}
		dims[dim] = true
		for _, cmd := range cmds {
			if !seen[cmd] {
				commands = append(commands, cmd)
				seen[cmd] = true
			}
		}
	}
	return commands, dims, partial
}

// Match the exact plan attested for this dimension. A platform can have
// several historical aliases for one probe or several complementary reads.
func modelCommands(platform string, dim evidence.Dimension, receipt cache.Receipt) ([]string, evidence.Status) {
	seen := make(map[string]bool)
	var commands []string
	status := evidence.StatusUnset
	for _, r := range receipt.Dimensions {
		if r.Dimension != dim {
			continue
		}
		if status != evidence.StatusUnset || !r.Status.Usable() || !r.Source.Available() {
			return nil, evidence.StatusFailed
		}
		// Multi-probe interface tables may combine independently refreshed
		// commands. A single-probe table must have exactly one origin and time.
		if len(r.Commands) == 1 && !r.MatchesCommand(r.Commands[0].Command) {
			return nil, evidence.StatusFailed
		}
		status = r.Status
		for _, c := range r.Commands {
			if !vendors.ReplayCommand(platform, c.Command, dim) || seen[c.Command] {
				return nil, evidence.StatusFailed
			}
			seen[c.Command] = true
			if c.Digest == "" {
				status = evidence.StatusPartial
				continue
			}
			commands = append(commands, c.Command)
		}
	}
	return commands, status
}

// Count usable rows without building a second copy of the device's tables.
func projectDevice(ctx context.Context, d *swtele.Device, dims map[evidence.Dimension]bool, req replay.Request, page *replay.Page[modelRow]) error {
	rejected := false
	add := func(row modelRow, valid bool) {
		if !valid || row.VLAN < 0 || row.VLAN > 4094 || (row.Interface != "" && !swtele.ValidPortName(row.Interface)) {
			rejected = true
			return
		}
		page.Add(req, row)
	}
	scope := modelScopes(req)
	switch req.Table {
	case "interfaces":
		appendRows(ctx, d.Interfaces.All(), interfaceRow, add)
	case "counters", "rates":
		measuredRows(ctx, d, req.Table, add)
	case "clock":
		if clock, ok := d.System.Clock.Get(); ok && !clock.IsZero() {
			add(modelRow{Clock: new(clock.UTC())}, true)
		}
	case "ntp":
		ntpRows(ctx, d.System.NTP, add)
	case "environment":
		environmentRows(ctx, &d.System, add)
	case "aggregates":
		appendRows(ctx, d.Aggregates, aggregateRow, add)
	case "mac":
		appendRows(ctx, d.L2.MACs, macRow, add)
	case "arp":
		appendRows(ctx, d.L3.ARP, func(e swtele.ARPEntry) (modelRow, bool) {
			row, ok := arpRow(e)
			row.ScopeID = scope(e.VRF)
			return row, ok
		}, add)
	case "system":
		add(systemRow(d, dims))
	case "resources":
		resourceRows(ctx, d, dims, add)
	case "optics":
		opticsRows(ctx, d, add)
	case "neighbors":
		appendRows(ctx, d.Neighbors, neighborRow, add)
	case "routes":
		routeRows(ctx, d, scope, add)
	case "routing_peers":
		for _, peer := range d.L3.Peers {
			if err := ctx.Err(); err != nil {
				return err
			}
			if dims[peer.Dimension()] {
				add(peerRow(peer, scope))
			}
		}
	}
	if rejected {
		page.Gaps = append(page.Gaps, "invalid_table_row")
	} else if page.Total == 0 {
		switch req.Table {
		case "rates", "counters", "clock", "ntp", "environment":
			page.Gaps = append(page.Gaps, "table_unavailable")
		}
	}
	return ctx.Err()
}

func appendRows[T any](ctx context.Context, rows []T, project func(T) (modelRow, bool), add addModelRow) {
	for _, entry := range rows {
		if ctx.Err() != nil {
			return
		}
		add(project(entry))
	}
}

func interfaceRow(port *swtele.Interface) (modelRow, bool) {
	row := modelRow{Interface: port.Name, Kind: port.Kind, Admin: port.Admin, Oper: port.Oper, Protocol: port.Protocol}
	if port.Speed.OK {
		row.Speed = &port.Speed.V
	}
	if port.MTU.OK {
		row.MTU = &port.MTU.V
	}
	return row, port.Name != ""
}

func aggregateRow(a swtele.Aggregate) (modelRow, bool) {
	selected := 0
	for _, member := range a.Members {
		if member.Selected {
			selected++
		}
	}
	return modelRow{Interface: a.Name, Mode: a.Mode, Members: new(len(a.Members)), Selected: &selected}, a.Name != ""
}

func macRow(e swtele.MACEntry) (modelRow, bool) {
	if e.MAC.IsZero() {
		return modelRow{}, false
	}
	row := modelRow{MAC: e.MAC.String(), VLAN: e.VLAN, Learning: e.Kind}
	switch {
	case e.Kind == swtele.MACRemote:
		if !e.Remote.IsValid() || e.Remote.Zone() != "" {
			return modelRow{}, false
		}
		row.RemoteVTEP = e.Remote.String()
	case e.Kind != swtele.MACSystem:
		row.Interface = e.Port
	}
	return row, true
}

func arpRow(e swtele.ARPEntry) (modelRow, bool) {
	if !e.IP.IsValid() || e.IP.Zone() != "" || !e.Incomplete && e.MAC.IsZero() {
		return modelRow{}, false
	}
	row := modelRow{IP: e.IP.String(), VLAN: e.VLAN, Interface: e.Interface, Incomplete: &e.Incomplete}
	if !e.MAC.IsZero() {
		row.MAC = e.MAC.String()
	}
	return row, true
}
