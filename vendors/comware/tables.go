package comware

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

// legend matches the key lines Comware prints above its tables.
var legend = regexp.MustCompile(`^\s*(?:Brief information on interfaces in (?:route|bridge) mode:|Link: ADM|Protocol: \(s\)|Speed: \(a\)|Duplex: \(a\)|Type: A - access|\*down: administratively down|\(s\): spoofing|Usage: Bandwidth utilization|Type: S-Static|Chassis ID : \*|\s+# -- -- Nearest|\s+Default -- -- Nearest|\s+(?:Default|#) -- -- |\s*Overflow: More than \d+ digits|\s*--: Not supported\.)`)

func blank(s string) bool { return strings.TrimSpace(s) == "" }

func decodeBrief(doc *clidoc.Doc, st *state) {
	doc.MarkMatching(legend)
	route := clidoc.Header{"Interface", "Link", "Protocol"}
	bridge := clidoc.Header{"Interface", "Link", "Speed", "Duplex", "Type", "PVID"}
	from := 0
	for {
		t, next, ok := doc.FindTable(from, blank, bridge, route)
		if !ok {
			return
		}
		from = next
		for _, row := range t.Rows {
			var parsed bool
			if t.Variant == 0 {
				parsed = briefBridgeRow(doc, st, row)
			} else {
				parsed = briefRouteRow(doc, st, row)
			}
			if parsed {
				doc.Mark(row)
			}
		}
	}
}

func briefRouteRow(doc *clidoc.Doc, st *state, row parse.Line) bool {
	f := clidoc.Fields(row.Text, 5)
	if len(f) < 3 {
		return false
	}
	i := port(st, f[0])
	if !setLink(doc, i, row, f[1]) || upDown(f[2]) == swtele.StateUnknown && !clidoc.Null(f[2]) {
		return false
	}
	if i.Protocol == swtele.StateUnknown {
		i.Protocol = upDown(f[2])
	}
	if len(f) > 4 && i.Desc == "" {
		i.Desc = f[4]
	}
	return true
}

func briefBridgeRow(doc *clidoc.Doc, st *state, row parse.Line) bool {
	f := clidoc.Fields(row.Text, 7)
	if len(f) < 6 {
		return false
	}
	i := port(st, f[0])
	vlan, speed := clidoc.Int(f[5]), clidoc.Speed(f[2])
	invalidVLAN := !clidoc.Null(f[5]) && (!vlan.OK || vlan.V < 1 || vlan.V > 4094)
	invalidSpeed := !speed.OK && !clidoc.Null(f[2]) && !strings.EqualFold(f[2], "auto")
	if invalidVLAN || invalidSpeed || !setLink(doc, i, row, f[1]) {
		return false
	}
	if !i.Speed.OK {
		i.Speed = speed
	}
	if !i.AutoSpeed.OK && !clidoc.Null(f[2]) {
		i.AutoSpeed = swtele.Some(strings.Contains(f[2], "(a)") || strings.EqualFold(f[2], "auto"))
	}
	if i.Duplex == swtele.DuplexUnknown {
		switch {
		case strings.HasPrefix(f[3], "F"):
			i.Duplex = swtele.DuplexFull
		case strings.HasPrefix(f[3], "H"):
			i.Duplex = swtele.DuplexHalf
		}
	}
	sw := switching(i)
	if sw.Mode == swtele.ModeUnknown {
		switch f[4] {
		case "A":
			sw.Mode = swtele.ModeAccess
		case "T":
			sw.Mode = swtele.ModeTrunk
		case "H":
			sw.Mode = swtele.ModeHybrid
		}
	}
	if !sw.PVID.OK {
		sw.PVID = vlan
	}
	if len(f) > 6 && i.Desc == "" {
		i.Desc = f[6]
	}
	return true
}

func setLink(doc *clidoc.Doc, i *swtele.Interface, row parse.Line, link string) bool {
	admin, oper := swtele.StateUnknown, upDown(link)
	switch strings.ToUpper(link) {
	case "UP", "DOWN":
		admin = swtele.StateUp
	case "ADM":
		admin = swtele.StateDown
	case "STBY":
	default:
		if i.Oper == swtele.StateUnknown || oper == swtele.StateUnknown {
			return false
		}
	}
	if !doc.InterfaceSummary(i, row, admin, oper) {
		doc.Mark(row)
		return false
	}
	if i.Oper == swtele.StateUnknown {
		i.Admin, i.Oper = admin, oper
		if admin == swtele.StateDown {
			i.DownCause = swtele.CauseAdmin
		}
	}
	return true
}

func decodeBriefDown(doc *clidoc.Doc, st *state) {
	doc.MarkMatching(legend)
	from := 0
	for {
		t, next, ok := doc.FindTable(from, blank, clidoc.Header{"Interface", "Link", "Cause"})
		if !ok {
			return
		}
		from = next
		for _, row := range t.Rows {
			f := clidoc.Fields(row.Text, 3)
			if len(f) < 2 {
				continue
			}
			i := port(st, f[0])
			if !setLink(doc, i, row, f[1]) {
				continue
			}
			cause := ""
			if len(f) == 3 {
				cause = strings.ToLower(f[2])
			}
			if i.Oper == swtele.StateDown && i.DownCause == swtele.CauseNone {
				i.DownCause = downCause(cause)
			}
			doc.Mark(row)
		}
	}
}

func downCause(cause string) swtele.DownCause {
	switch {
	case cause == "":
		return swtele.CauseNone
	case strings.HasPrefix(cause, "not connected"):
		return swtele.CauseNotConnected
	case strings.HasPrefix(cause, "administratively"):
		return swtele.CauseAdmin
	case strings.HasPrefix(cause, "stp"):
		return swtele.CauseSTP
	case strings.Contains(cause, "link-aggregation"):
		return swtele.CauseAggregate
	}
	return swtele.CauseOther
}

func decodeIPBrief(doc *clidoc.Doc, st *state) {
	doc.MarkMatching(legend)
	t, _, ok := doc.FindTable(0, blank, clidoc.Header{"Interface", "Physical", "Protocol", "IP"})
	if !ok {
		return
	}
	for _, row := range t.Rows {
		f := strings.Fields(row.Text)
		if len(f) < 4 {
			continue
		}
		i := port(st, f[0])
		if i.Oper == swtele.StateUnknown {
			i.Oper = upDown(f[1])
			if strings.HasPrefix(f[1], "*") {
				i.Admin, i.DownCause = swtele.StateDown, swtele.CauseAdmin
			}
		}
		if i.Protocol == swtele.StateUnknown {
			i.Protocol = upDown(f[2])
		}
		if len(i.Addresses) == 0 {
			if p, ok := addrCell(f[3]); ok {
				i.Addresses = append(i.Addresses, swtele.IfAddr{Prefix: p, Primary: true})
			}
		}
		if len(f) > 4 && !clidoc.Null(f[4]) && t.Header.Text != "" && strings.Contains(t.Header.Text, "VPN") {
			i.VRF = f[4]
		}
		doc.Mark(row)
	}
}

// addrCell parses "10.0.0.1" (as a host prefix) or "10.0.0.1/24".
func addrCell(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

func decodeCounts(in bool) func(*clidoc.Doc, *state) {
	return func(doc *clidoc.Doc, st *state) {
		doc.MarkMatching(legend)
		t, _, ok := doc.FindTable(0, blank, clidoc.Header{"Interface", "Total (pkts)", "Broadcast", "Multicast", "Err"})
		if !ok {
			return
		}
		for _, row := range t.Rows {
			f := strings.Fields(row.Text)
			if len(f) != 5 {
				continue
			}
			i := port(st, f[0])
			dir := &i.Counters.Out
			if in {
				dir = &i.Counters.In
			}
			fill(&dir.Packets, clidoc.Uint(f[1]))
			fill(&dir.Bcast, clidoc.Uint(f[2]))
			fill(&dir.Multicst, clidoc.Uint(f[3]))
			fill(&dir.Errors, clidoc.Uint(f[4]))
			doc.Mark(row)
		}
	}
}

func decodeRates(in bool) func(*clidoc.Doc, *state) {
	return func(doc *clidoc.Doc, st *state) {
		doc.MarkMatching(legend)
		t, _, ok := doc.FindTable(0, blank, clidoc.Header{"Interface", "Usage", "Total"}, clidoc.Header{"Interface", "Total"})
		if !ok {
			return
		}
		total := 2 - t.Variant // the second spelling has no Usage column
		for _, row := range t.Rows {
			f := strings.Fields(row.Text)
			if len(f) <= total {
				continue
			}
			i := port(st, f[0])
			if in {
				fill(&i.Rates.InPps, clidoc.Float(f[total]))
			} else {
				fill(&i.Rates.OutPps, clidoc.Float(f[total]))
			}
			doc.Mark(row)
		}
	}
}

// fill sets dst from v when dst is absent: display interface is the
// preferred source and decoded first.
func fill[T any](dst *swtele.Opt[T], v swtele.Opt[T]) {
	if !dst.OK {
		*dst = v
	}
}

func decodeFlapProtection(doc *clidoc.Doc, st *state) {
	doc.MarkMatching(regexp.MustCompile(`^Link-flap protection: `))
	t, _, ok := doc.FindTable(0, blank, clidoc.Header{"Interface", "Link-flap", "Status"})
	if !ok {
		return
	}
	for _, row := range t.Rows {
		f := strings.Fields(row.Text)
		if len(f) < 3 {
			continue
		}
		port(st, f[0])
		doc.Mark(row)
	}
}

func decodeSTPDown(doc *clidoc.Doc, st *state) {
	for _, l := range doc.Lines {
		if strings.EqualFold(strings.TrimSpace(l.Text), "STP is not configured.") {
			st.dev.L2.STP.Enabled = swtele.Some(false)
			doc.Mark(l)
		}
	}
	t, _, ok := doc.FindTable(0, blank, clidoc.Header{"Down Port", "Reason"})
	if !ok {
		return
	}
	for _, row := range t.Rows {
		f := clidoc.Fields(row.Text, 2)
		if len(f) < 1 {
			continue
		}
		p := swtele.STPPort{Port: longName(f[0]), Down: true}
		if len(f) == 2 {
			p.Reason = f[1]
		}
		st.dev.L2.STP.Ports = append(st.dev.L2.STP.Ports, p)
		doc.Mark(row)
	}
}

// arpHeaders are the spellings of the ARP table header across releases.
var arpHeader = regexp.MustCompile(`^IP [Aa]ddress\s+MAC [Aa]ddress\s+(?:VLAN/VSI name|VLAN/VSI|VLAN|VID)\s+Interface`)

func decodeARP(doc *clidoc.Doc, st *state) {
	doc.MarkMatching(legend)
	in := false
	for _, l := range doc.Lines {
		switch {
		case arpHeader.MatchString(strings.TrimSpace(l.Text)):
			in = true
			doc.Mark(l)
			continue
		case !in, blank(l.Text):
			continue
		}
		f := strings.Fields(l.Text)
		if len(f) < 6 {
			continue
		}
		vlan := f[2]
		if strings.ContainsFunc(vlan, unicode.IsLetter) {
			// This column may contain a VSI name rather than a VLAN number.
			vlan = ""
		}
		e, ok := (clidoc.ARPCells{IP: f[0], MAC: f[1], VLAN: vlan, Age: f[4], AgeUnit: time.Minute}).Entry()
		if !ok {
			continue
		}
		e.Interface, e.Kind = longName(f[3]), f[len(f)-1]
		st.dev.L3.ARP = append(st.dev.L3.ARP, e)
		doc.Mark(l)
	}
}

var macHeader = regexp.MustCompile(`^MAC Address\s+VLAN ID\s+State\s+Port`)

func decodeMAC(doc *clidoc.Doc, st *state) {
	ports := map[string]string{}
	in := false
	for _, l := range doc.Lines {
		switch {
		case macHeader.MatchString(strings.TrimSpace(l.Text)):
			in = true
			doc.Mark(l)
			continue
		case !in, blank(l.Text):
			continue
		}
		f := strings.Fields(l.Text)
		if len(f) < 4 {
			continue
		}
		mac, err := swtele.ParseMAC(f[0])
		if err != nil {
			continue
		}
		name, found := ports[f[3]]
		if !found {
			name = longName(f[3])
			ports[f[3]] = name
		}
		e := swtele.MACEntry{MAC: mac, VLAN: clidoc.Int(f[1]).Or(0), Port: name, Kind: macKind(f[2])}
		st.dev.L2.MACs = append(st.dev.L2.MACs, e)
		doc.Mark(l)
	}
}

func macKind(state string) swtele.MACKind {
	switch strings.ToLower(state) {
	case "learned", "client":
		return swtele.MACDynamic
	case "config", "static":
		return swtele.MACStatic
	case "dot1x", "auth", "mac-auth", "portsecurity":
		return swtele.MACAuth
	case "blocked", "blackhole":
		return swtele.MACBlocked
	}
	return swtele.MACOther
}

var (
	ospfProcess = regexp.MustCompile(`^\s*OSPF Process (\d+) with Router ID (\S+)`)
	ospfArea    = regexp.MustCompile(`^\s*Area: (\S+)`)
	ospfHeader  = regexp.MustCompile(`^\s*Router ID\s+Address\s+Pri\s+Dead-Time\s+State\s+Interface`)
	ospfRow     = regexp.MustCompile(`^\s*(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\S+/\s*\S+)\s+(\S+)\s*$`)
	ospfLegend  = regexp.MustCompile(`^\s*(?:Neighbor Brief Information|OSPF is not configured\.|Area: )`)
)

func decodeOSPF(doc *clidoc.Doc, st *state) {
	process, area := "", ""
	doc.MarkMatching(ospfLegend)
	for _, l := range doc.Lines {
		if strings.TrimSpace(l.Text) == "OSPF is not configured." {
			st.dev.L3.PeerTables = append(st.dev.L3.PeerTables, swtele.PeerTable{Proto: swtele.ProtoOSPF, Family: "ipv4"})
			continue
		}
		if m := ospfProcess.FindStringSubmatch(l.Text); m != nil {
			process, area = m[1], ""
			doc.Mark(l)
			continue
		}
		if m := ospfArea.FindStringSubmatch(l.Text); m != nil {
			area = m[1]
			continue
		}
		if ospfHeader.MatchString(l.Text) {
			doc.Mark(l)
			continue
		}
		m := ospfRow.FindStringSubmatch(l.Text)
		if m == nil {
			continue
		}
		state := strings.ReplaceAll(m[5], " ", "")
		p := swtele.Peer{Proto: swtele.ProtoOSPF, Process: process, Area: area, RouterID: m[1], State: state, Interface: longName(m[6])}
		p.Address, _ = netip.ParseAddr(m[2])
		rid, _ := netip.ParseAddr(p.RouterID)
		if !rid.Is4() || !p.Address.Is4() {
			continue
		}
		p.Established = clidoc.OSPFEstablished(state)
		st.dev.L3.Peers = append(st.dev.L3.Peers, p)
		doc.Mark(l)
	}
}

var (
	bgpTotal  = regexp.MustCompile(`^\s*Total number of peers\s*:\s*(\d+)(?:\s+Peers in established state\s*:\s*(\d+))?\s*$`)
	bgpHeader = regexp.MustCompile(`^\s*\*?\s*Peer\s+AS\s+MsgRcvd\s+MsgSent\s+OutQ\s+PrefRcv\s+Up/Down\s+State`)
	bgpRow    = regexp.MustCompile(`^\s*\*?\s*(\S+)\s+(\d+(?:\.\d+)?)\s+\d+\s+\d+\s+\d+\s+(\d+)\s+(\S+)\s+(\S+)\s*$`)
	bgpInfo   = regexp.MustCompile(`^\s*(?:BGP local router ID|Local AS number|\* - Dynamically created peer|\^ - Peer created|Peers in established state)`)
)

func decodeBGP(doc *clidoc.Doc, st *state) {
	total, established := 0, 0
	doc.MarkMatching(bgpInfo)
	doc.MarkMatching(bgpHeader)
	for _, l := range doc.Lines {
		m := bgpRow.FindStringSubmatch(l.Text)
		if m == nil {
			continue
		}
		addr, err := netip.ParseAddr(m[1])
		if err != nil {
			continue
		}
		p := swtele.Peer{Proto: swtele.ProtoBGP, Family: "ipv4", Address: addr, AS: m[2], State: m[5]}
		p.Prefixes = clidoc.Int(m[3])
		p.Up = bgpUptime(m[4])
		p.Established = strings.EqualFold(m[5], "Established")
		total++
		if p.Established {
			established++
		}
		st.dev.L3.Peers = append(st.dev.L3.Peers, p)
		doc.Mark(l)
	}
	hasTotal := false
	for _, line := range doc.Lines {
		if m := bgpTotal.FindStringSubmatch(line.Text); m != nil {
			hasTotal = true
			doc.Mark(line)
			if clidoc.Int(m[1]).Or(-1) != total || m[2] != "" && clidoc.Int(m[2]).Or(-1) != established {
				doc.Issue(clidoc.IssueMismatch, &line)
			}
		}
	}
	if total == 0 && !hasTotal {
		doc.Issue(clidoc.IssueEmptyBody, nil)
	}
	doc.CheckCount("Peers in established state", established)
	st.dev.L3.PeerTables = append(st.dev.L3.PeerTables, swtele.PeerTable{Proto: swtele.ProtoBGP, Family: "ipv4"})
}

// bgpUptime parses "0568h44m"; "****h00m" overflows at 9999 hours and is
// reported as that bound.
func bgpUptime(s string) swtele.Opt[time.Duration] {
	if strings.HasPrefix(s, "****h") {
		return swtele.Some(9999 * time.Hour)
	}
	return clidoc.Duration(s)
}

// count is a small helper for cross-checks.
func mismatch(doc *clidoc.Doc, what string, want, got int) {
	if want != got {
		doc.Issue(clidoc.IssueMismatch, nil, evidence.Field{Key: "what", Value: what})
	}
}
