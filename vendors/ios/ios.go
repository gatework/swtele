// Package ios decodes Cisco IOS and IOS-XE command outputs (Catalyst
// switches) into the swtele device model.
package ios

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

type state struct {
	dev *swtele.Device
	loc *time.Location
}

var steps = []clidoc.Step[*state]{
	clidoc.NewVersionStep("show version", decodeVersion),
	// Offline replay only. The live telemetry plan does not request endpoint data.
	clidoc.NewStep("show authentication sessions", decodeAccess, swtele.DimAccessSessions),
	clidoc.NewStep("show interfaces", decodeInterfaces, swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates, swtele.DimAddresses),
	clidoc.NewStep("show interfaces description", decodeDescription, swtele.DimInterfaces),
	clidoc.NewStep("show interfaces status", decodeStatus, swtele.DimInterfaces),
	clidoc.NewStep("show interfaces status err-disabled", decodeErrDisabled, swtele.DimInterfaces),
	clidoc.NewStep("show errdisable recovery", decodeAccount),
	clidoc.NewStep("show ip interface brief", decodeIPBrief, swtele.DimAddresses),
	clidoc.NewStep("show interfaces transceiver detail", decodeTransceiver, swtele.DimOptics),
	clidoc.NewStep("show etherchannel summary", decodeEtherchannel, swtele.DimAggregates),
	// Additional switch tables are for offline replay only.
	clidoc.NewStep("show lacp internal", decodeLACP, swtele.DimAggregates),
	clidoc.NewStep("show lacp neighbor", decodeLACP, swtele.DimAggregates),
	clidoc.NewStep("show interfaces trunk", func(d *clidoc.Doc, st *state) {
		d.CiscoTrunk(func(name string) *swtele.Interface { return port(st, name) })
	}, swtele.DimInterfaces),
	clidoc.NewStep("show spanning-tree", func(d *clidoc.Doc, st *state) { d.CiscoSpanningTree(&st.dev.L2.STP, longName) }, swtele.DimSTP),
	clidoc.NewStep("show spanning-tree mst configuration", func(d *clidoc.Doc, st *state) { d.MSTConfiguration(&st.dev.L2.STP, false) }, swtele.DimSTP),
	clidoc.NewStep("show processes cpu sorted", decodeCPU, swtele.DimCPU),
	clidoc.NewStep("show processes memory sorted", decodeMemory, swtele.DimMemory),
	clidoc.NewStep("show environment all", decodeEnvironment, swtele.DimEnvironment),
	clidoc.NewStep("show ip ospf neighbor", decodeOSPF, swtele.DimOSPF),
	clidoc.NewStep("show ip bgp summary", decodeBGP("ipv4"), swtele.DimBGP),
	clidoc.NewStep("show bgp ipv6 unicast summary", decodeBGP("ipv6"), swtele.DimBGP),
	clidoc.NewStep("show ipv6 route", decodeIPv6Routes, swtele.DimForwarding),
	clidoc.NewPrefixStep("show ipv6 route vrf ", decodeIPv6Routes, swtele.DimForwarding),
	clidoc.NewStep("show ip route", decodeRoutes, swtele.DimForwarding),
	{Command: "show ip route DEST", Dims: []evidence.Dimension{swtele.DimRouteLookups}, Decode: decodePointRIB, RouteLookup: pointRIB},
	{Command: "show ip cef DEST", Dims: []evidence.Dimension{swtele.DimRouteLookups}, Decode: decodePointCEF, RouteLookup: pointCEF},
	clidoc.NewPrefixStep("show ip route vrf ", decodeRoutes, swtele.DimForwarding),
	clidoc.NewStep("show ip arp", decodeARP, swtele.DimARP),
	clidoc.NewStep("show mac address-table", decodeMAC, swtele.DimMAC),
	clidoc.NewPrefixStep("show logging", decodeLog, swtele.DimLogs).WithEmptyBody(),
	clidoc.NewStep("show lldp neighbors detail", decodeLLDP, swtele.DimNeighbors),
	clidoc.NewStep("show cdp neighbors detail", decodeCDP, swtele.DimNeighbors),
	clidoc.NewStep("show clock detail", decodeClock, swtele.DimClock),
	clidoc.NewStep("show ntp status", decodeNTP, swtele.DimNTP),
	clidoc.NewStep("show ntp associations", decodeNTPAssociations, swtele.DimNTP),
	clidoc.NewStep("show ip route summary", decodeRouteSummary, swtele.DimRouteSummary),
	clidoc.NewStep("show ipv6 route summary", decodeRouteSummary, swtele.DimRouteSummary),
	clidoc.NewStep("show vrf", decodeVRFs, swtele.DimVRFs),
	clidoc.NewStep("show ip route 0.0.0.0 0.0.0.0", decodeDefaultPrefix, swtele.DimRoutePrefixes),
}

var (
	iosRelease    = regexp.MustCompile(`(?i)^(?:Cisco IOS([ -]XE)? Software\b|IOS \(tm\)).*?,\s*Version\s+([^,\s]+)`)
	chassisUptime = regexp.MustCompile(`^(\S+) uptime is (.+)$`)
)

var versionLines = regexp.MustCompile(`(?i)^\s*(?:Cisco IOS(?:.XE)? Software|.+ uptime is |cisco \S+ .*processor|Processor board ID ` +
	`|Copyright |Compiled |System (?:image file|returned to ROM)|Configuration register is )`)

var versionNotice = regexp.MustCompile(`(?i)^\s*(?:Technical Support:|All rights reserved\b|licensed under the GNU\b` +
	`|Software code licensed under\b|with ABSOLUTELY NO WARRANTY\b|GPL code under the\b` +
	`|documentation or "License Notice"|or the applicable URL\b|software\.$` +
	`|This product contains cryptographic\b|States and local country\b|use\. Delivery of Cisco\b` +
	`|third-party authority to\b|Importers, exporters, distributors\b|compliance with U\.S\.` +
	`|agree to comply with\b|to comply with U\.S\.|A summary of U\.S\.` +
	`|https?://(?:www\.)?cisco\.com/|If you require further\b|export@cisco\.com)`)
var versionInventory = regexp.MustCompile(`(?i)^\s*(?:ROM:|BOOTLDR:|Uptime for this control processor is\b|System restarted at\b` +
	`|Last reload reason:|Technology Package License Information:` +
	`|Technology-package\s+Technology-package|Current\s+Type\s+Next reboot` +
	`|(?:[\w-]+\s+)+(?:Smart License|Subscription Smart License)\b` +
	`|(?:Next reload )?(?:AIR )?license Level:|Smart Licensing Status:|-{4,}` +
	`|\d+\s+(?:\S+\s+){0,3}Ethernet interfaces?\b|\d+\s*K bytes of\b|Base Ethernet MAC Address\s*:` +
	`|Motherboard (?:Assembly|Revision|Serial) Number\s*:|Model Revision Number\s*:` +
	`|System Serial Number\s*:|Switch \d+\s*$)`)

// RecognizesVersion reports whether a trimmed line is an IOS or IOS-XE software banner.
func RecognizesVersion(line string) bool { return iosRelease.MatchString(line) }

func decodeVersion(doc *clidoc.Doc, st *state) {
	doc.MarkMatching(versionLines)
	doc.MarkMatching(versionNotice)
	doc.MarkMatching(versionInventory)
	facts := doc.VersionFacts("cisco_ios")
	// ROM and component banners can also contain "Software, Version".
	facts.Version, facts.Hostname, facts.Uptime = "", "", ""
	for _, line := range doc.Lines {
		text := strings.TrimSpace(line.Text)
		if m := iosRelease.FindStringSubmatch(text); m != nil {
			if facts.Version == "" || m[1] != "" {
				facts.Version = m[2]
			}
			doc.Mark(line)
		}
		if m := chassisUptime.FindStringSubmatch(text); m != nil && facts.Uptime == "" {
			facts.Hostname, facts.Uptime = m[1], m[2]
			doc.Mark(line)
		}
		label, value, ok := clidoc.Label(line.Text)
		if ok && strings.EqualFold(label, "Model Number") && value != "" {
			facts.Model = value
			doc.Mark(line)
		}
	}
	doc.RecordVersion(&st.dev.System, facts)
}

// Options tune decoding.
type Options struct {
	Location *time.Location
	OnOutput clidoc.Observer
}

// Decode builds the device model from the outputs of one capture.
func Decode(ctx context.Context, id device.Device, c capture.Capture, o Options) (*swtele.Device, error) {
	loc := clidoc.DeviceLocation(o.Location)
	dev := swtele.New(id, c.RecordedAt())
	newState := func(d *swtele.Device) *state { return &state{dev: d, loc: loc} }
	if err := clidoc.Run(ctx, dev, c, steps, newState, o.OnOutput); err != nil {
		return nil, fmt.Errorf("ios: %w", err)
	}
	for _, a := range dev.Aggregates {
		for _, m := range a.Members {
			if i := dev.Interfaces.Get(m.Port); i != nil {
				i.Aggregate = a.Name
			}
		}
	}
	return dev, nil
}

// Commands returns every command the decoder understands.
func Commands() []string { return clidoc.Commands(steps) }

// Feeds returns the dimensions command feeds.
func Feeds(command string) []evidence.Dimension { return clidoc.Feeds(steps, command) }

func blank(s string) bool { return strings.TrimSpace(s) == "" }

// abbreviations of IOS tables.
var abbreviations = map[string]string{
	"Twe": "TwentyFiveGigE", "Hu": "HundredGigE", "Fo": "FortyGigabitEthernet", "Te": "TenGigabitEthernet",
	"Gi": "GigabitEthernet", "Fa": "FastEthernet", "Po": "Port-channel", "Vl": "Vlan", "Lo": "Loopback",
	"Ap": "AppGigabitEthernet", "Tu": "Tunnel",
}

var shortName = regexp.MustCompile(`^([A-Za-z-]+)(\d.*)$`)

func longName(name string) string {
	name = swtele.CleanName(name)
	if m := shortName.FindStringSubmatch(name); m != nil {
		if long, ok := abbreviations[m[1]]; ok {
			return long + m[2]
		}
	}
	return name
}

func kindOf(name string) swtele.Kind {
	switch n := strings.ToLower(name); {
	case strings.HasPrefix(n, "port-channel"):
		return swtele.KindAggregate
	case strings.HasPrefix(n, "vlan"):
		return swtele.KindSVI
	case strings.HasPrefix(n, "loopback"):
		return swtele.KindLoopback
	case strings.HasPrefix(n, "tunnel"):
		return swtele.KindTunnel
	case strings.HasPrefix(n, "null"):
		return swtele.KindNull
	case n == "gigabitethernet0/0":
		return swtele.KindMgmt
	case strings.Contains(n, "gig") || strings.Contains(n, "ethernet"):
		return swtele.KindPhysical
	}
	return swtele.KindVirtual
}

func port(st *state, name string) *swtele.Interface {
	i := st.dev.Interfaces.Ensure(longName(name))
	if i.Kind == swtele.KindUnknown {
		i.Kind = kindOf(i.Name)
	}
	return i
}

func fill[T any](dst *swtele.Opt[T], v swtele.Opt[T]) {
	if !dst.OK {
		*dst = v
	}
}

var (
	ifHeader = regexp.MustCompile(`^(\S+) is (up|down|administratively down|deleted), line protocol is (up|down)(?:\s*\((\S+)\))?`)
	ifRules  = []struct {
		re *regexp.Regexp
		do func(m []string, i *swtele.Interface)
	}{
		{regexp.MustCompile(`^Hardware is .*?, address is ([0-9a-f.]{14})`), func(m []string, i *swtele.Interface) { i.MAC, _ = swtele.ParseMAC(m[1]) }},
		{regexp.MustCompile(`^Description: (.*)$`), func(m []string, i *swtele.Interface) { i.Desc = strings.TrimSpace(m[1]) }},
		{regexp.MustCompile(`^Internet address is (\S+)`), func(m []string, i *swtele.Interface) {
			if p, err := netip.ParsePrefix(m[1]); err == nil {
				i.Addresses = append(i.Addresses, swtele.IfAddr{Prefix: p, Primary: true})
			}
		}},
		{regexp.MustCompile(`^MTU (\d+) bytes`), func(m []string, i *swtele.Interface) { i.MTU = clidoc.Int(m[1]) }},
		{regexp.MustCompile(`^(Full|Half|Auto)-duplex, ([^,]+)(?:, link type is \S+)?(?:, media type is (.*))?$`), func(m []string, i *swtele.Interface) {
			switch m[1] {
			case "Full":
				i.Duplex = swtele.DuplexFull
			case "Half":
				i.Duplex = swtele.DuplexHalf
			}
			if !strings.HasPrefix(strings.ToLower(m[2]), "auto") {
				i.Speed = clidoc.Speed(strings.ReplaceAll(m[2], " ", ""))
			}
			if m[3] != "" {
				i.Media = strings.TrimSpace(m[3])
			}
		}},

		{regexp.MustCompile(`^Input queue: .*Total output drops: (\d+)`), func(m []string, i *swtele.Interface) { i.Counters.Out.Discards = clidoc.Uint(m[1]) }},
		{regexp.MustCompile(`^Received (\d+) broadcasts \((\d+) (?:IP )?multicasts?\)`), func(m []string, i *swtele.Interface) {
			i.Counters.In.Bcast, i.Counters.In.Multicst = clidoc.Uint(m[1]), clidoc.Uint(m[2])
		}},
		{regexp.MustCompile(`^Output (\d+) broadcasts \((\d+) (?:IP )?multicasts?\)`), func(m []string, i *swtele.Interface) {
			i.Counters.Out.Bcast, i.Counters.Out.Multicst = clidoc.Uint(m[1]), clidoc.Uint(m[2])
		}},
	}
	ifIgnored = regexp.MustCompile(`^(?:Fec is |reliability |Encapsulation |Keepalive |input flow-control|output flow-control|ARP type|Last input|Queueing strategy|Output queue|Members in this channel|No. of active members|Member \d+ :|Interface is unnumbered|Internet address will|MTU |Auto-duplex|Down Reason|L2 Switched|L3 in Switched|L3 out Switched|Encapsulation 802|Carrier delay|Tunnel |Time since|Last state change|.*VLAN Id|Media-type configured|Hardware is |Full-duplex|Half-duplex|Auto-speed|Port-channel|Keepalive not|Interface .* is in|Timeout|Total|Unknown|Down)`)
)

func decodeInterfaces(doc *clidoc.Doc, st *state) {
	_, blocks := doc.Blocks(ifHeader.MatchString)
	for _, block := range blocks {
		m := ifHeader.FindStringSubmatch(block[0].Text)
		i := port(st, m[1])
		doc.InterfaceBlock(i, block[0], m[2] != "deleted")
		i.Admin, i.Oper, i.Protocol = swtele.StateUp, swtele.StateDown, swtele.StateDown
		switch m[2] {
		case "up":
			i.Oper = swtele.StateUp
		case "administratively down":
			i.Admin, i.DownCause = swtele.StateDown, swtele.CauseAdmin
		}
		if m[3] == "up" {
			i.Protocol = swtele.StateUp
		}
		if m[4] == "err-disabled" {
			i.DownCause = swtele.CauseErrDisabled
		}
		doc.Mark(block[0])
		for _, l := range block[1:] {
			if doc.CounterClear(l, &i.Counters) || doc.CiscoRate(l, &i.Rates) || ifLine(strings.TrimSpace(l.Text), i) {
				doc.Mark(l)
			}
		}
	}
}

func ifLine(text string, i *swtele.Interface) bool {
	if text == "" {
		return true
	}
	for _, r := range ifRules {
		if m := r.re.FindStringSubmatch(text); m != nil {
			r.do(m, i)
			return true
		}
	}
	if items, ok := counterItems(text); ok {
		return counters(i, items)
	}
	return ifIgnored.MatchString(text)
}

// counterItem is one "<n> <label>" pair of a counter line.
type counterItem struct{ value, label string }

// counterItems splits "0 runts, 0 giants, 0 throttles" into pairs; ok is
// false for any other line shape.
func counterItems(text string) ([]counterItem, bool) {
	var out []counterItem
	for part := range strings.SplitSeq(text, ",") {
		f := strings.Fields(part)
		if len(f) < 2 || !clidoc.Uint(f[0]).OK {
			return nil, false
		}
		out = append(out, counterItem{value: f[0], label: strings.Join(f[1:], " ")})
	}
	return out, len(out) > 0
}

func counters(i *swtele.Interface, items []counterItem) bool {
	c := &i.Counters
	// IOS prints packet counts and octets on the same line. An absent
	// direction must not turn the other direction into the first sample.
	var direction *swtele.Direction
	for _, it := range items {
		v := clidoc.Uint(it.value)
		switch it.label {
		case "packets input":
			direction = &c.In
			direction.Packets = v
		case "packets output":
			direction = &c.Out
			direction.Packets = v
		case "bytes":
			if direction == nil {
				return false
			}
			direction.Octets = v
			direction = nil
		case "runts":
			c.Runts = v
		case "giants":
			c.Giants = v
		case "throttles":
			c.Throttles = v
		case "input errors":
			c.In.Errors = v
		case "CRC":
			c.CRC = v
		case "frame":
			c.Frame = v
		case "overrun":
			c.Overruns = v
		case "no buffer":
			c.NoBuffer = v
		case "pause input":
			c.In.Pause = v
		case "pause output":
			c.Out.Pause = v
		case "output errors":
			c.Out.Errors = v
		case "collisions":
			c.Collisions = v
		case "interface resets":
			c.Resets = v
		case "late collision":
			c.LateColl = v
		case "underruns":
			c.Underruns = v
		}
	}
	return true
}
