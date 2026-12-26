package operator

import (
	"context"
	"regexp"
	"slices"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	op "github.com/gatework/netops/operator"
	"github.com/gatework/netops/operator/replay"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

// modelRow contains only measured values, decoder enums and validated keys.
// Descriptions, VRF names, configuration and raw diagnostics stay private.
type modelRow struct {
	Interface  string         `json:"interface,omitempty"`
	Kind       swtele.Kind    `json:"kind,omitempty"`
	Admin      swtele.State   `json:"admin,omitempty"`
	Oper       swtele.State   `json:"oper,omitempty"`
	Protocol   swtele.State   `json:"protocol,omitempty"`
	Speed      *uint64        `json:"speed_bps,omitempty"`
	MTU        *int           `json:"mtu,omitempty"`
	Mode       swtele.AggMode `json:"mode,omitempty"`
	Members    *int           `json:"members,omitempty"`
	Selected   *int           `json:"selected,omitempty"`
	VLAN       int            `json:"vlan,omitempty"`
	MAC        string         `json:"mac,omitempty"`
	Learning   swtele.MACKind `json:"learning,omitempty"`
	RemoteVTEP string         `json:"remote_vtep,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Incomplete *bool          `json:"incomplete,omitempty"`
}

var modelTables = []string{"interfaces", "aggregates", "mac", "arp"}

func modelOperation(s scope) op.Operation {
	return replay.Model("swtele", "从指定采集批次读取一台设备的接口状态、聚合成员数量、MAC 转发表或 ARP 记录。", s.environment, s.bound,
		modelTables, decodeModel)
}

func decodeModel(ctx context.Context, req replay.Request) (replay.Page[modelRow], error) {
	var page replay.Page[modelRow]
	if err := ctx.Err(); err != nil {
		return page, err
	}
	if !slices.Contains(modelTables, req.Table) {
		return page, op.ErrArguments
	}
	dim := evidence.Dimension(req.Table)
	id := req.Member.Device
	if vendors.DriverPlatform(id.Platform) == "" {
		page.Gaps = []string{"unsupported_platform"}
		return page, nil
	}
	commands, status := modelCommands(id.Platform, dim, req.Member.Receipt)
	if len(commands) == 0 || !status.Usable() {
		page.Gaps = []string{"table_unavailable"}
		return page, nil
	}
	raw, ids, gaps := req.Select(commands)
	page.Gaps, page.Evidence = gaps, ids
	if len(raw.Outputs) == 0 {
		return page, ctx.Err()
	}
	d, err := vendors.Decode(ctx, id, raw, vendors.Options{})
	if err != nil {
		page.Gaps = append(page.Gaps, "decode_failed")
		return page, ctx.Err()
	}
	decoded := d.Coverage.Status(dim)
	if !decoded.Usable() {
		page.Gaps = append(page.Gaps, "table_unavailable")
		return page, nil
	}
	if !status.Complete() || !decoded.Complete() {
		page.Gaps = append(page.Gaps, "table_partial")
	}
	if err := projectDevice(ctx, d, dim, req, &page); err != nil {
		return replay.Page[modelRow]{}, err
	}
	return page, nil
}

// Match the exact plan attested for this dimension. A platform can have
// several historical aliases for one probe or several complementary reads.
func modelCommands(platform string, dim evidence.Dimension, receipt cache.Receipt) ([]string, evidence.Status) {
	allowed := vendors.DecoderCommandsFor(platform, []evidence.Dimension{dim})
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
			if !slices.Contains(allowed, c.Command) || slices.Contains(commands, c.Command) {
				return nil, evidence.StatusFailed
			}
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
func projectDevice(ctx context.Context, d *swtele.Device, dim evidence.Dimension, req replay.Request, page *replay.Page[modelRow]) error {
	rejected := false
	add := func(row modelRow, valid bool) {
		if !valid || row.VLAN < 0 || row.VLAN > 4094 || (row.Interface != "" && !validPort(row.Interface)) {
			rejected = true
			return
		}
		page.Add(req, row)
	}
	switch dim {
	case swtele.DimInterfaces:
		for _, port := range d.Interfaces.All() {
			add(interfaceRow(port), port.Name != "")
		}
	case swtele.DimAggregates:
		for _, a := range d.Aggregates {
			add(aggregateRow(a), a.Name != "")
		}
	case swtele.DimMAC:
		for _, entry := range d.L2.MACs {
			if err := ctx.Err(); err != nil {
				return err
			}
			add(macRow(entry))
		}
	case swtele.DimARP:
		for _, entry := range d.L3.ARP {
			if err := ctx.Err(); err != nil {
				return err
			}
			add(arpRow(entry))
		}
	}
	if rejected {
		page.Gaps = append(page.Gaps, "invalid_table_row")
	}
	return ctx.Err()
}

// InterfaceKey normalizes vendor aliases but passes unknown text through.
// Only known families with a bounded numeric suffix can cross this boundary.
var portToken = regexp.MustCompile(`^[a-zA-Z0-9./:-]+$`)
var modelPort = regexp.MustCompile(`^(?:(?:hundred|forty|twentyfive|ten|m-)?gigabitethernet|(?:fast|smartrate-)?ethernet|bridge-aggregation|route-aggregation|aggregate|port-channel|trunk|loopback|inloopback|tunnel|register-tunnel|vlan|mgmt|management|ae|if|null|nve|port|mgt|vswitchif|redundant|ha|hsci)?[0-9]+(?:[./:-][0-9]+)*$`)

func validPort(name string) bool {
	return len(name) <= 64 && portToken.MatchString(name) && modelPort.MatchString(swtele.InterfaceKey(name))
}

func interfaceRow(port *swtele.Interface) modelRow {
	row := modelRow{Interface: port.Name, Kind: port.Kind, Admin: port.Admin, Oper: port.Oper, Protocol: port.Protocol}
	if port.Speed.OK {
		row.Speed = &port.Speed.V
	}
	if port.MTU.OK {
		row.MTU = &port.MTU.V
	}
	return row
}

func aggregateRow(a swtele.Aggregate) modelRow {
	selected := 0
	for _, member := range a.Members {
		if member.Selected {
			selected++
		}
	}
	return modelRow{Interface: a.Name, Mode: a.Mode, Members: new(len(a.Members)), Selected: &selected}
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
