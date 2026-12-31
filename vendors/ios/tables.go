package ios

import (
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

// decodeStatus reads "Port Name Status Vlan Duplex Speed Type"; Name is
// truncated and Type may contain spaces, so cells are cut at offsets.
func decodeStatus(doc *clidoc.Doc, st *state) {
	var cols parse.Columns
	for _, l := range doc.Lines {
		text := l.Text
		switch {
		case blank(text):
		case strings.HasPrefix(text, "Port ") && strings.Contains(text, "Status"):
			cols, _ = parse.HeaderColumns(text, "Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type")
		case cols.Len() > 0:
			c := clidoc.CiscoStatusCells(cols, text)
			if c[0] == "" {
				continue
			}
			i := port(st, c[0])
			if i.Desc == "" && !clidoc.Null(c[1]) {
				i.Desc = c[1]
			}
			fill(&i.Speed, clidoc.Speed(strings.TrimPrefix(c[5], "a-")))
			if i.Media == "" && !clidoc.Null(c[6]) {
				i.Media = c[6]
			}
			switch v := c[3]; {
			case v == "trunk":
				sw(i).Mode = swtele.ModeTrunk
			case v == "routed":
				sw(i).Mode = swtele.ModeRouted
			case clidoc.Int(v).OK:
				s := sw(i)
				s.Mode, s.PVID = swtele.ModeAccess, clidoc.Int(v)
			}
			if !doc.CiscoPortStatus(i, l, c[2]) {
				continue
			}
		default:
			continue
		}
		doc.Mark(l)
	}
}

func sw(i *swtele.Interface) *swtele.Switchport {
	if i.Switching == nil {
		i.Switching = &swtele.Switchport{}
	}
	return i.Switching
}

func decodeDescription(doc *clidoc.Doc, st *state) {
	var cols parse.Columns
	for _, l := range doc.Lines {
		switch {
		case blank(l.Text):
		case strings.HasPrefix(l.Text, "Interface ") && strings.Contains(l.Text, "Description"):
			cols, _ = parse.HeaderColumns(l.Text, "Interface", "Status", "Protocol", "Description")
		case cols.Len() > 0:
			c := cols.Cells(l.Text)
			if c[0] == "" {
				continue
			}
			if i := port(st, c[0]); i.Desc == "" && !clidoc.Null(c[3]) {
				i.Desc = c[3]
			}
		default:
			continue
		}
		doc.Mark(l)
	}
}

var errRow = regexp.MustCompile(`^(\S+)\s+.*\s(err-disabled)\s+(\S+)\s*$`)

func decodeErrDisabled(doc *clidoc.Doc, st *state) {
	for _, l := range doc.Lines {
		switch {
		case blank(l.Text), strings.HasPrefix(l.Text, "Port "):
		case errRow.MatchString(l.Text):
			i := port(st, errRow.FindStringSubmatch(l.Text)[1])
			doc.CiscoPortStatus(i, l, "err-disabled")
		default:
			continue
		}
		doc.Mark(l)
	}
}

// decodeAccount accounts for an output without ledger value.
func decodeAccount(doc *clidoc.Doc, _ *state) { doc.Mark(doc.Lines...) }

var ipRow = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(?:YES|NO)\s+\S+\s+(up|down|administratively down|deleted)\s+(up|down)\s*$`)

func decodeIPBrief(doc *clidoc.Doc, st *state) {
	for _, l := range doc.Lines {
		switch {
		case blank(l.Text), strings.HasPrefix(l.Text, "Interface "):
		case ipRow.MatchString(l.Text):
			m := ipRow.FindStringSubmatch(l.Text)
			i := port(st, m[1])
			if a, err := netip.ParseAddr(m[2]); err == nil && len(i.Addresses) == 0 {
				i.Addresses = append(i.Addresses, swtele.IfAddr{Prefix: netip.PrefixFrom(a, 32), Primary: true})
			}
		default:
			continue
		}
		doc.Mark(l)
	}
}

var (
	xcvrTable  = regexp.MustCompile(`^\s+(Temperature|Voltage|Current|Transmit|Receive|Optical)\b`)
	xcvrRow    = regexp.MustCompile(`^(\S+)\s+(?:(\d+|N/A)\s+)?(-?[\d.]+|N/A)\s*(\+\+|--|\+|-)?\s+(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)\s*$`)
	xcvrLegend = regexp.MustCompile(`^(?:mA: milliamperes|\+\+ : high alarm|A2D readouts|The threshold values|\s+High Alarm\s+High Warn|Port\s+(?:Lane\s+)?\(|-{5,}\s|\s+(?:Temperature|Voltage|Current|Transmit|Receive|Optical)\s+)`)
)

// decodeTransceiver reads the five tables of "show interfaces
// transceiver detail": temperature, voltage, current, transmit and
// receive power, each with high alarm, high warning, low warning and low
// alarm thresholds; current and power tables carry a lane column.
func decodeTransceiver(doc *clidoc.Doc, st *state) {
	table := ""
	var modules []*swtele.Transceiver
	for _, l := range doc.Lines {
		text := l.Text
		if m := xcvrTable.FindStringSubmatch(text); m != nil && !xcvrRow.MatchString(text) {
			table = m[1]
			if table == "Optical" {
				table = map[bool]string{true: "Transmit", false: "Receive"}[strings.Contains(text, "Transmit")]
			}
		}
		switch {
		case blank(text), xcvrLegend.MatchString(text):
		case table != "" && xcvrRow.MatchString(text):
			m := xcvrRow.FindStringSubmatch(text)
			v, ok := clidoc.DOMValues(m[3], m[5], m[6], m[7], m[8])
			if !ok {
				doc.Degrade(swtele.DimOptics, clidoc.IssueValue, &l)
				break
			}
			i := port(st, m[1])
			if i.Optics == nil {
				i.Optics = &swtele.Transceiver{Present: true, DOM: swtele.DOMSupported}
				modules = append(modules, i.Optics)
			}
			r := swtele.Reading{Value: v[0], Th: swtele.Thresholds{
				HighAlarm: v[1], HighWarn: v[2], LowWarn: v[3], LowAlarm: v[4]}}
			x := i.Optics
			switch table {
			case "Temperature":
				x.Temp = r
			case "Voltage":
				x.Voltage = r
			case "Current", "Transmit", "Receive":
				ln := x.EnsureLane(opticalLane(m[2]))
				if ln == nil {
					continue
				}
				switch table {
				case "Current":
					ln.Bias = r
				case "Transmit":
					ln.TxPower = r
				case "Receive":
					ln.RxPower = r
				}
			}
		default:
			continue
		}
		doc.Mark(l)
	}
	for _, x := range modules {
		x.NormalizeDOM()
	}
}

// Single-channel modules omit the lane column or report N/A.
func opticalLane(cell string) int {
	if cell == "" || cell == "N/A" {
		return 1
	}
	return clidoc.Int(cell).Or(0)
}

var (
	ecHeader = regexp.MustCompile(`^Group\s+Port-channel\s+Protocol\s+Ports$`)
	ecRow    = regexp.MustCompile(`^([1-9]\d*)\s+Po([1-9]\d*)\(([SR][UDM])\)\s+(LACP|PAgP|-)(?:\s+(.*))?$`)
	ecMember = regexp.MustCompile(`^((?:Et|Eth|Ethernet|Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Twe|TwentyFiveGigE|Fo|FortyGigabitEthernet|Hu|HundredGigE)\d+(?:/\d+){1,3})\(([PDIsHfuwd])\)$`)
	ecInfo   = regexp.MustCompile(`^(?:Flags:|[A-Za-z]\s+-\s+|Number of aggregators\s*:\s*\d+$)`)
	ecCount  = regexp.MustCompile(`^Number of channel-groups in use\s*:\s*(\d+)$`)
)

// Stage the summary until every group and wrapped member has been verified.
// A parsed prefix cannot prove that a port is absent or the set is unchanged.
type etherchannelTable struct {
	header  bool
	count   swtele.Opt[int]
	groups  []swtele.Aggregate
	numbers map[int]bool
	members map[string]bool
	current *swtele.Aggregate
	up      bool
}

func decodeEtherchannel(doc *clidoc.Doc, st *state) {
	table := etherchannelTable{numbers: make(map[int]bool), members: make(map[string]bool)}
	for _, l := range doc.Lines {
		if !table.read(l.Text) {
			doc.Issue(clidoc.IssueValue, &l)
			return
		}
		doc.Mark(l)
	}
	if !table.header || table.pending() || len(table.groups) == 0 && !table.count.OK {
		doc.Issue(clidoc.IssueValue, nil)
		return
	}
	if table.count.OK && table.count.V != len(table.groups) {
		doc.Issue(clidoc.IssueMismatch, nil)
		return
	}
	for _, group := range table.groups {
		port(st, group.Name).Kind = swtele.KindAggregate
	}
	st.dev.Aggregates = append(st.dev.Aggregates, table.groups...)
}

func (t *etherchannelTable) pending() bool {
	return t.current != nil && len(t.current.Members) == 0
}

func (t *etherchannelTable) read(raw string) bool {
	text := strings.TrimSpace(raw)
	if text == "" {
		if t.pending() {
			return false
		}
		t.current = nil
		return true
	}
	if !t.header {
		if ecHeader.MatchString(text) {
			t.header = true
			return true
		}
		if m := ecCount.FindStringSubmatch(text); m != nil && !t.count.OK {
			t.count = clidoc.Int(m[1])
			return t.count.OK
		}
		return ecInfo.MatchString(text)
	}
	if len(t.groups) == 0 && strings.Trim(text, "-+") == "" {
		return true
	}
	if m := ecRow.FindStringSubmatch(text); m != nil {
		return t.start(m)
	}
	return t.current != nil && (raw[0] == ' ' || raw[0] == '\t') && t.addMembers(text)
}

func (t *etherchannelTable) start(m []string) bool {
	id := clidoc.Int(m[1])
	if t.pending() || !id.OK || m[1] != m[2] || t.numbers[id.V] {
		return false
	}
	t.numbers[id.V] = true
	a := swtele.Aggregate{Name: longName("Po" + m[2]), Status: m[3]}
	switch m[4] {
	case "LACP":
		a.Mode = swtele.AggLACP
	case "PAgP":
		a.Mode = swtele.AggPAgP
	case "-":
		a.Mode = swtele.AggStatic
	}
	t.groups = append(t.groups, a)
	t.current = &t.groups[len(t.groups)-1]
	t.up = m[3][1] == 'U'
	return m[5] == "" || t.addMembers(m[5])
}

func (t *etherchannelTable) addMembers(text string) bool {
	if text == "--" && !t.up && t.pending() {
		t.current = nil
		return true
	}
	for token := range strings.FieldsSeq(text) {
		m := ecMember.FindStringSubmatch(token)
		if m == nil || m[2] == "P" && !t.up {
			return false
		}
		name := longName(m[1])
		key := swtele.InterfaceKey(name)
		if t.members[key] {
			return false
		}
		t.members[key] = true
		t.current.Members = append(t.current.Members, swtele.AggMember{Port: name, Status: m[2], Selected: m[2] == "P"})
	}
	return true
}

var (
	cpuLine = regexp.MustCompile(`^CPU utilization for five seconds: (\d+)%(?:/\d+%)?; one minute: (\d+)%; five minutes: (\d+)%`)
	procRow = regexp.MustCompile(`^\s*(?:PID\s|\d+\s+\d+|\d+ Total\s*$)`)
	poolRow = regexp.MustCompile(`^\s*(\S+(?: \S)?) Pool Total:\s*(\d+) Used:\s*(\d+) Free:\s*(\d+)`)
)

func decodeCPU(doc *clidoc.Doc, st *state) {
	for _, l := range doc.Lines {
		switch {
		case blank(l.Text), procRow.MatchString(l.Text):
		case cpuLine.MatchString(l.Text):
			m := cpuLine.FindStringSubmatch(l.Text)
			st.dev.System.CPU = append(st.dev.System.CPU, swtele.CPULoad{
				Unit: swtele.Unit{Slot: 1},
				Now:  doc.Percentage(swtele.DimCPU, &l, m[1]),
				Min1: doc.Percentage(swtele.DimCPU, &l, m[2]),
				Min5: doc.Percentage(swtele.DimCPU, &l, m[3]),
			})
		default:
			continue
		}
		doc.Mark(l)
	}
}

// decodeMemory reads the processor pool; the other pools and the process
// table carry no ledger value.
func decodeMemory(doc *clidoc.Doc, st *state) {
	for _, l := range doc.Lines {
		switch {
		case blank(l.Text), procRow.MatchString(l.Text):
		case poolRow.MatchString(l.Text):
			if m := poolRow.FindStringSubmatch(l.Text); m[1] == "Processor" {
				st.dev.System.Memory = append(st.dev.System.Memory, swtele.MemoryUsage{Unit: swtele.Unit{Slot: 1},
					Total: clidoc.Uint(m[2]), Used: clidoc.Uint(m[3]), Free: clidoc.Uint(m[4])})
			}
		default:
			continue
		}
		doc.Mark(l)
	}
}

var (
	envSwitch = regexp.MustCompile(`^Switch:? ?(\d+)\s*$`)
	envSensor = regexp.MustCompile(`^\s(.+?)\s{2,}(\S+)\s+(\S+)\s+(-?\d+) (mV|Celsius|mA|W)\s*$`)
	envPSU    = regexp.MustCompile(`^(PS\d+)\s+(\S+)\s+\S+\s+(?:\d+ W\s+)?(\S+)\s`)
	envFan    = regexp.MustCompile(`^(FM\d+|\d+)\s+(\S+)\s+`)
	envInfo   = regexp.MustCompile(`^(?:Sensor List:|\s+Sensor\s+Location|Power\s+Fan States|Supply\s+Model|Fan\s+Fan States|Tray\s+Status|-{5,}|\s*SYSTEM|Switch\s+FAN|---)`)
)

func decodeEnvironment(doc *clidoc.Doc, st *state) {
	sys := &st.dev.System
	member := 0
	for _, l := range doc.Lines {
		text := l.Text
		switch {
		case blank(text), envInfo.MatchString(text):
		case envSwitch.MatchString(text):
			member = clidoc.Int(envSwitch.FindStringSubmatch(text)[1]).Or(0)
		case envSensor.MatchString(text):
			m := envSensor.FindStringSubmatch(text)
			if m[5] == "Celsius" {
				sys.Sensors = append(sys.Sensors, swtele.Sensor{Name: strings.TrimSpace(m[1]) + " " + m[2], Value: clidoc.Float(m[4])})
			}
		case envPSU.MatchString(text):
			m := envPSU.FindStringSubmatch(text)
			sys.PSUs = append(sys.PSUs, swtele.Component{Unit: swtele.Unit{Chassis: member}, ID: m[1], Model: m[2], Status: m[3], OK: swtele.Some(m[3] == "ok" || m[3] == "OK")})
		case envFan.MatchString(text):
			m := envFan.FindStringSubmatch(text)
			sys.Fans = append(sys.Fans, swtele.Component{Unit: swtele.Unit{Chassis: member}, ID: m[1], Status: m[2], OK: swtele.Some(strings.EqualFold(m[2], "ok"))})
		default:
			continue
		}
		doc.Mark(l)
	}
}

var (
	ospfRow = regexp.MustCompile(`^(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+(\S+/\s*\S+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s*$`)
	bgpRow  = regexp.MustCompile(`^(\S+)\s+4\s+(\d+(?:\.\d+)?)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\S+)\s+(\S+(?: \(\S+\))?)\s*$`)
	bgpInfo = regexp.MustCompile(`^(?:BGP router identifier|BGP table version|\d+(?:/\d+)? .*(?:entries|bytes)|BGP using|\d+ received paths|BGP activity|\d+ networks peaked)`)
)

func decodeOSPF(doc *clidoc.Doc, st *state) {
	for _, l := range doc.Lines {
		switch {
		case blank(l.Text), strings.HasPrefix(l.Text, "Neighbor ID"):
		case ospfRow.MatchString(l.Text):
			m := ospfRow.FindStringSubmatch(l.Text)
			p := swtele.Peer{Proto: swtele.ProtoOSPF, RouterID: m[1], State: strings.ReplaceAll(m[3], " ", ""), Interface: longName(m[6])}
			p.Address, _ = netip.ParseAddr(m[5])
			p.Established = clidoc.OSPFEstablished(p.State)
			st.dev.L3.Peers = append(st.dev.L3.Peers, p)
		default:
			continue
		}
		doc.Mark(l)
	}
}

var bgpHeader = regexp.MustCompile(`^Neighbor\s+V\s+AS\s+MsgRcvd\s+MsgSent\s+TblVer\s+InQ\s+OutQ\s+Up/Down\s+State/PfxRcd$`)

func decodeBGP(family string) func(*clidoc.Doc, *state) {
	return func(doc *clidoc.Doc, st *state) {
		hasTable := false
		for index := 0; index < len(doc.Lines); index++ {
			line := doc.Lines[index]
			text := strings.TrimSpace(line.Text)
			switch {
			case bgpHeader.MatchString(text):
				hasTable = true
			case blank(text), bgpInfo.MatchString(text), strings.EqualFold(text, "For address family: "+family+" Unicast"):
			default:
				addr, err := netip.ParseAddr(text)
				wrapped := err == nil && addr.Is6() && index+1 < len(doc.Lines)
				if wrapped {
					// IOS wraps long peer addresses before the BGP version column.
					text += " " + strings.TrimSpace(doc.Lines[index+1].Text)
				}
				p, ok := bgpPeer(family, text)
				if !ok {
					continue
				}
				st.dev.L3.Peers = append(st.dev.L3.Peers, p)
				if wrapped {
					index++
					doc.Mark(doc.Lines[index])
				}
				hasTable = true
			}
			doc.Mark(line)
		}
		if hasTable {
			st.dev.L3.PeerTables = append(st.dev.L3.PeerTables, swtele.PeerTable{Proto: swtele.ProtoBGP, Family: family})
		} else {
			doc.Issue(clidoc.IssueEmptyBody, nil)
		}
	}
}

func bgpPeer(family, text string) (swtele.Peer, bool) {
	m := bgpRow.FindStringSubmatch(text)
	if m == nil {
		return swtele.Peer{}, false
	}
	addr, err := netip.ParseAddr(m[1])
	if err != nil {
		return swtele.Peer{}, false
	}
	p := swtele.Peer{Proto: swtele.ProtoBGP, Family: family, Address: addr, AS: m[2], Up: clidoc.Duration(m[3]), State: m[4]}
	if n := clidoc.Int(m[4]); n.OK && n.V >= 0 {
		p.State, p.Prefixes, p.Established = "Established", n, true
	}
	return p, true
}

var arpRow = regexp.MustCompile(`^Internet\s+(\S+)\s+(\S+)\s+([0-9a-f.]{14}|Incomplete)\s+ARPA\s*(\S*)`)

func decodeARP(doc *clidoc.Doc, st *state) {
	for _, l := range doc.Lines {
		switch {
		case blank(l.Text), strings.HasPrefix(l.Text, "Protocol "):
		case arpRow.MatchString(l.Text):
			m := arpRow.FindStringSubmatch(l.Text)
			port := longName(m[4])
			vlan, named := strings.CutPrefix(port, "Vlan")
			if !named {
				vlan = ""
			}
			e, ok := (clidoc.ARPCells{IP: m[1], MAC: m[3], Age: m[2], AgeUnit: time.Minute, VLAN: vlan}).Entry()
			if !ok {
				continue
			}
			e.Interface = port
			if m[2] == "-" {
				e.Kind = "local"
			}
			st.dev.L3.ARP = append(st.dev.L3.ARP, e)
		default:
			continue
		}
		doc.Mark(l)
	}
}

var (
	macRow  = regexp.MustCompile(`^\s*(\d+|All)\s+([0-9a-f.]{14})\s+(\S+)\s+(\S+)\s*$`)
	macInfo = regexp.MustCompile(`^(?:\s+Mac Address Table|-{5,}|Vlan\s+Mac Address|----\s|Total Mac Addresses)`)
)

func decodeMAC(doc *clidoc.Doc, st *state) {
	for _, l := range doc.Lines {
		switch {
		case blank(l.Text), macInfo.MatchString(l.Text):
		case macRow.MatchString(l.Text):
			m := macRow.FindStringSubmatch(l.Text)
			mac, err := swtele.ParseMAC(m[2])
			if err != nil {
				continue
			}
			e := swtele.MACEntry{MAC: mac, VLAN: clidoc.Int(m[1]).Or(0), Port: longName(m[4]), Kind: swtele.MACDynamic}
			switch {
			case m[4] == "CPU" || m[1] == "All":
				e.Kind = swtele.MACSystem
			case strings.EqualFold(m[3], "STATIC"):
				e.Kind = swtele.MACStatic
			}
			st.dev.L2.MACs = append(st.dev.L2.MACs, e)
		default:
			continue
		}
		doc.Mark(l)
	}
}

var logEntry = regexp.MustCompile(`^[*.]?(\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)(?: \S+)?: %([A-Z0-9_]+)-(\d)-([A-Z0-9_]+): (.*)$`)

func decodeLog(doc *clidoc.Doc, st *state) {
	if doc.Empty() {
		// An include filter prints no header when its expression matches no records.
		expr, ok := strings.CutPrefix(doc.Command, "show logging | include ")
		if !ok || strings.TrimSpace(expr) == "" {
			doc.Issue(clidoc.IssueEmptyBody, nil)
		}
		return
	}
	year := st.dev.Observed.Year()
	for _, l := range doc.Lines {
		m := logEntry.FindStringSubmatch(l.Text)
		if m == nil {
			continue
		}
		e := swtele.LogEvent{Module: m[2], Severity: clidoc.Int(m[3]).Or(0), Mnemonic: m[4], Text: m[5]}
		stamp := strings.Join(strings.Fields(strings.SplitN(m[1], ".", 2)[0]), " ")
		if t, err := time.ParseInLocation("Jan _2 15:04:05 2006", stamp+" "+itoaYear(year), st.loc); err == nil {
			e.At = swtele.Some(t.UTC())
		}
		st.dev.Logs = append(st.dev.Logs, e)
		doc.Mark(l)
	}
}

func itoaYear(y int) string { return time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC).Format("2006") }

var (
	lldpRule   = regexp.MustCompile(`^-{10,}$`)
	lldpDetail = regexp.MustCompile(`(?i)^(?:(?:Physical media capabilities|Media attachment unit type|Port Description)\s*-?\s*not advertised|Auto Negotiation(?: -)? (?:not supported|supported,? disabled|supported,? enabled)|\.?[0-9]+(?:\.[0-9]+){5,}\.?|other/unknown)$`)
	lldpKV     = regexp.MustCompile(`^([A-Za-z][A-Za-z ]*?)\s*:\s?(.*)$`)
)

// decodeLLDP reads "------" separated neighbor blocks; the system
// description and management addresses continue on following lines.
func decodeLLDP(doc *clidoc.Doc, st *state) {
	var cur *swtele.Neighbor
	count := 0
	flush := func() {
		if cur != nil && cur.LocalPort != "" {
			count++
			port(st, cur.LocalPort)
			st.dev.Neighbors = append(st.dev.Neighbors, *cur)
		}
		cur = nil
	}
	inDesc := false
	for _, l := range doc.Lines {
		text := strings.TrimSpace(l.Text)
		switch {
		case lldpRule.MatchString(text):
			flush()
			cur, inDesc = &swtele.Neighbor{Protocol: "lldp"}, false
		case text == "":
		case cur == nil:
			continue
		case strings.HasPrefix(text, "Time remaining:"):
			inDesc = false
		case strings.HasPrefix(text, "System Description:"):
			inDesc = true
		case inDesc:
			cur.SysDesc = strings.TrimSpace(cur.SysDesc + "\n" + text)
		case strings.HasPrefix(text, "IP: "):
			if !cur.MgmtAddr.IsValid() {
				cur.MgmtAddr, _ = netip.ParseAddr(strings.TrimPrefix(text, "IP: "))
			}
		case lldpKV.MatchString(text):
			m := lldpKV.FindStringSubmatch(text)
			if !lldpField(cur, strings.ToLower(m[1]), strings.TrimSpace(m[2])) {
				continue
			}
		case lldpDetail.MatchString(text):
		case strings.HasPrefix(text, "IPV6: "):
			if a, err := netip.ParseAddr(strings.TrimSpace(strings.TrimPrefix(text, "IPV6: "))); err != nil || !a.Is6() {
				continue
			}
		default:
			continue
		}
		doc.Mark(l)
	}
	flush()
	doc.CheckCount("Total entries displayed", count)
}

func lldpField(cur *swtele.Neighbor, key, v string) bool {
	switch key {
	case "local intf":
		cur.LocalPort = longName(v)
	case "chassis id":
		cur.ChassisID = v
		cur.ChassisMAC, _ = swtele.ParseMAC(v)
	case "port id":
		cur.Port = v
	case "port description":
		cur.PortDesc = v
	case "system name":
		cur.System = v
	case "vlan id":
		cur.PVID = clidoc.Int(v)
	case "enabled capabilities":
		cur.Capabilities = strings.Split(v, ",")
	case "management addresses", "system capabilities", "oid", "physical media capabilities", "media attachment unit type":
	default:
		return false
	}
	return true
}

var (
	cdpStart = regexp.MustCompile(`^Device ID: ?(.*)$`)
	cdpIntf  = regexp.MustCompile(`^Interface: (\S+),\s+Port ID \(outgoing port\): (\S+)`)
	cdpPlat  = regexp.MustCompile(`^Platform: ([^,]+),`)
	cdpAddr  = regexp.MustCompile(`^\s+IP address: (\S+)`)
)

// decodeCDP adds neighbors seen only through CDP and the platform of the
// LLDP ones.
func decodeCDP(doc *clidoc.Doc, st *state) {
	pre, blocks := doc.Blocks(cdpStart.MatchString)
	var cdp []swtele.Neighbor
	for _, l := range pre {
		if clidoc.Rule(l.Text) {
			doc.Mark(l)
		}
	}
	for _, block := range blocks {
		n := cdpNeighbor(doc, block)
		if n.LocalPort == "" {
			doc.Issue(clidoc.IssueValue, &block[0])
			continue
		}
		port(st, n.LocalPort)
		cdp = append(cdp, n)
	}
	doc.CheckCount("Total cdp entries displayed", len(cdp))
	clidoc.MergeCDP(st.dev, cdp)
}

func cdpNeighbor(doc *clidoc.Doc, block []parse.Line) swtele.Neighbor {
	n := swtele.Neighbor{Protocol: "cdp", System: strings.TrimSpace(cdpStart.FindStringSubmatch(block[0].Text)[1])}
	doc.Mark(block[0])
	version := false
	for _, l := range block[1:] {
		switch text := l.Text; {
		case blank(text), clidoc.Rule(text):
		case cdpIntf.MatchString(text):
			m := cdpIntf.FindStringSubmatch(text)
			n.LocalPort, n.Port = longName(m[1]), m[2]
		case cdpPlat.MatchString(text):
			n.Platform = strings.TrimSpace(cdpPlat.FindStringSubmatch(text)[1])
		case cdpAddr.MatchString(text):
			a, err := netip.ParseAddr(cdpAddr.FindStringSubmatch(text)[1])
			if err != nil {
				continue
			}
			if !n.MgmtAddr.IsValid() {
				n.MgmtAddr = a
			}
		default:
			label, _, _ := clidoc.Label(text)
			switch strings.ToLower(label) {
			case "version":
				version = true
			case "advertisement version":
				version = false
			case "entry address(es)", "management address(es)", "holdtime", "duplex", "native vlan", "vtp management domain":
			default:
				if !version {
					continue
				}
			}
		}
		doc.Mark(l)
	}
	return n
}
