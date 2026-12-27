package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
)

// A table belongs to one device, VRF and evidence source. A path is one
// reported forwarding choice for a selected destination prefix.
type deviceRouteTable struct {
	Device, VRF, Source, Label string
	Mgmt                       netip.Addr
	ObservedAt                 time.Time
	Paths                      []deviceRoutePath
	notes                      []string
}

type deviceRoutePath struct {
	Prefix      netip.Prefix
	Protocol    swtele.Protocol
	NextHop     swtele.NextHop
	LogicalPort string
}

type deviceRouteOutput struct {
	strings.Builder
	restore func(*deviceRouteTable)
}

func (s *session) deviceRouteOutput(ctx context.Context) *deviceRouteOutput {
	out := &deviceRouteOutput{}
	if s.runtime {
		return out
	}
	evidence := s.r.App.RouteDisplay(s.v)
	out.restore = func(t *deviceRouteTable) {
		if t.Source != "rib" && t.Source != "fib" || !t.Mgmt.IsValid() {
			return
		}
		dev := s.v.Ledger.ByMgmt(t.Mgmt)
		if dev == nil || len(t.Paths) == 0 {
			return
		}
		table := dev.L3.Table(t.VRF, swtele.RouteFamily(t.Paths[0].Prefix.Addr()))
		if table == nil || !t.ObservedAt.Equal(table.ObservedAt) {
			return
		}
		for i := range t.Paths {
			p := &t.Paths[i]
			p.NextHop = evidence.NextHop(ctx, t.Mgmt, t.VRF, p.Prefix, p.Protocol, p.NextHop)
		}
	}
	return out
}

func routeSelectionText(selection string) string {
	switch selection {
	case swtele.SelectionCandidate:
		return "按候选路由推算，设备选路待确认"
	case swtele.SelectionEqualCost:
		return "等价候选（ECMP），设备选路待确认"
	case swtele.SelectionIncomparable:
		return "有多个候选，现有属性无法判定优先顺序"
	}
	return ""
}

func (t *deviceRouteTable) addSelection(prefix netip.Prefix, selection string) {
	if msg := routeSelectionText(selection); msg != "" {
		note := prefix.String() + "　" + msg
		if !slices.Contains(t.notes, note) {
			t.notes = append(t.notes, note)
		}
	}
}

func routeProtocolName(proto swtele.Protocol, reported string) string {
	// Keep protocol subtypes such as O_ASE1 and O IA. Spell out simple
	// protocol codes so that the same route is readable across platforms.
	switch strings.ToLower(reported) {
	case "", "c", "s", "l", "b", "o", "direct", "connected", "static", "local", "bgp", "ospf":
	default:
		return reported
	}
	switch string(proto) {
	case "connected", "direct":
		return "Direct"
	case "static":
		return "Static"
	case "local":
		return "Local"
	default:
		return dash(cmp.Or(strings.ToUpper(string(proto)), reported))
	}
}

func routeNumber(n swtele.Opt[uint64]) string {
	if n.OK {
		return strconv.FormatUint(n.V, 10)
	}
	return "-"
}

func (p deviceRoutePath) columns() [6]string {
	n := p.NextHop
	next := n.Reported.NextHop
	if next == "" {
		switch {
		case n.Address.IsValid():
			next = n.Address.String()
		case n.Action == "lookup":
			next = "查 VRF"
		default:
			next = routeDecision(n)
		}
	}
	if n.VRF != "" && !strings.Contains(next, "%") {
		next += " (" + n.VRF + ")"
	}
	return [6]string{p.Prefix.String(), routeProtocolName(p.Protocol, n.Reported.Protocol),
		routeNumber(n.Preference), routeNumber(n.Metric), next, cmp.Or(n.Reported.Interface, n.Interface, p.LogicalPort, "-")}
}

func routeSource(s string) string {
	if prefix, ok := strings.CutSuffix(s, "_lookup"); ok {
		return strings.ToUpper(prefix) + " 点查"
	}
	return strings.ToUpper(s)
}

func (t *deviceRouteTable) write(out *deviceRouteOutput) {
	if len(t.Paths) == 0 {
		return
	}
	// Replayed display fields belong only to observed device routes.
	if out.restore != nil && len(t.notes) == 0 {
		out.restore(t)
	}
	rows := [][6]string{{"Destination/Mask", "Proto", "Pre", "Cost", "NextHop", "Interface"}}
	destinations := make(map[netip.Prefix]bool)
	var previous [6]string
	for _, path := range t.Paths {
		if !path.Prefix.IsValid() {
			continue
		}
		destinations[path.Prefix] = true
		cols := path.columns()
		cells := cols
		if cols[0] == previous[0] {
			cells[0] = ""
			if slices.Equal(cols[1:4], previous[1:4]) {
				clear(cells[1:4])
			}
		}
		rows = append(rows, cells)
		previous = cols
	}
	if len(rows) == 1 {
		return
	}
	label := term.SingleLine(t.Device) + "  VRF " + term.SingleLine(cmp.Or(t.VRF, "default"))
	if t.Source != "" {
		label += "  " + routeSource(t.Source)
	}
	if t.Label != "" {
		label += "  " + term.SingleLine(t.Label)
	}
	if len(rows) > 2 {
		label += fmt.Sprintf("  Destinations: %d  Routes: %d", len(destinations), len(rows)-1)
	}
	fmt.Fprintln(out, label)
	writeDeviceColumns(out, rows)
	for _, note := range t.notes {
		fmt.Fprintln(out, note)
	}
}

// An empty leading cell repeats the preceding route, as in a device CLI.
// Width accounts for IPv6 addresses and for terminal-wide Chinese characters.
func writeDeviceColumns(out *deviceRouteOutput, rows [][6]string) {
	var widths [6]int
	for i := range rows {
		for j, v := range rows[i] {
			cell := term.SingleLine(v)
			rows[i][j] = cell
			widths[j] = max(widths[j], term.Width(cell))
		}
	}
	for _, row := range rows {
		for i, cell := range row {
			out.WriteString(cell)
			if i < len(row)-1 {
				out.WriteString(strings.Repeat(" ", widths[i]-term.Width(cell)+2))
			}
		}
		out.WriteByte('\n')
	}
}

func writeRouteFooter(out *deviceRouteOutput, note string) {
	if note != "" {
		fmt.Fprintln(out, note)
	}
}
