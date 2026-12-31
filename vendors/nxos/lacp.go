package nxos

import (
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	lacpHeader = regexp.MustCompile(`^Interface (\S+) is (?:up|down)$`)
	lacpGroup  = regexp.MustCompile(`^Channel group is (\d+) port channel is Po(\d+)$`)
	lacpInfo   = regexp.MustCompile(`^(?:(?:PDUs|Markers|Marker response|Unknown packets|Illegal packets) (?:sent|rcvd): \d+$|Lag Id: |Operational as |MAC Address=|Operational key=|LACP_(?:Activity|Timeout)=|Partner information refresh timeout=|(?:Actor|Partner) Admin State=)`)
	lacpID     = regexp.MustCompile(`(?i)^0x[0-9a-f]{1,4},(?:[0-9a-f]{1,2}-){5}[0-9a-f]{1,2}$`)
	lacpIndex  = regexp.MustCompile(`(?i)^0x[0-9a-f]{1,4},(0x[0-9a-f]{1,4})$`)
)

type lacpEnd struct {
	system, index string
	bits          swtele.LACPFlags
	state         map[string]bool
}

func (e *lacpEnd) read(text, side string) bool {
	key, value, ok := strings.Cut(text, "=")
	if !ok {
		return false
	}
	value = strings.TrimSpace(value)
	switch key {
	case "System Identifier":
		if e.system != "" || !lacpID.MatchString(value) {
			return false
		}
		priority, mac, _ := strings.Cut(value, ",")
		octets := strings.Split(mac, "-")
		for i, part := range octets {
			if len(part) == 1 {
				octets[i] = "0" + part
			}
		}
		e.system = strings.ToLower(priority + "," + strings.Join(octets, ":"))
	case "Port Identifier":
		match := lacpIndex.FindStringSubmatch(value)
		if e.index != "" || match == nil {
			return false
		}
		e.index = match[1]
	case side + " Oper State":
		if e.bits != "" {
			return false
		}
		e.bits, ok = clidoc.LACPState(value)
		return ok
	case "Synchronization", "Collecting", "Distributing":
		if _, exists := e.state[key]; exists {
			return false
		}
		if key == "Synchronization" {
			e.state[key] = value == "IN_SYNC"
			return value == "IN_SYNC" || value == "OUT_OF_SYNC"
		}
		e.state[key] = value == "true"
		return value == "false" || value == "true"
	default:
		return false
	}
	return true
}

// A blank operational octet does not establish aggregation or expiry state.
// Explicit per-bit observations must agree with the reported mask.
func (e *lacpEnd) consistent() bool {
	if e.bits == "" {
		return false
	}
	for key, bit := range map[string]rune{"Synchronization": 'D', "Collecting": 'E', "Distributing": 'F'} {
		if set, ok := e.state[key]; ok && set != strings.ContainsRune(string(e.bits), bit) {
			return false
		}
	}
	return true
}

type lacpPort struct {
	local, peer     lacpEnd
	group           string
	neighbor, actor bool
}

func (p *lacpPort) read(text, name string) bool {
	switch {
	case text == "" || lacpInfo.MatchString(text):
		return true
	case lacpGroup.MatchString(text):
		ids := lacpGroup.FindStringSubmatch(text)
		if ids[1] != ids[2] || p.group != "" {
			return false
		}
		p.group = longName("Po" + ids[1])
	case strings.HasPrefix(text, "Local Port: "):
		f := strings.Fields(text)
		if len(f) < 3 || swtele.InterfaceKey(longName(f[2])) != swtele.InterfaceKey(name) || p.actor {
			return false
		}
		p.actor = true
	case strings.HasPrefix(text, "Neighbor: "):
		if p.neighbor || !p.actor {
			return false
		}
		p.neighbor = true
	case p.neighbor:
		return p.peer.read(text, "Partner")
	case p.actor:
		return p.local.read(text, "Actor")
	default:
		return false
	}
	return true
}

func decodeLACP(doc *clidoc.Doc, st *state) {
	_, blocks := doc.Blocks(lacpHeader.MatchString)
	if len(blocks) == 0 {
		doc.Issue(clidoc.IssueMismatch, nil)
	}
	seen := map[*swtele.AggMember]bool{}
	for _, block := range blocks {
		readLACPMember(doc, st, block, seen)
	}
}

func readLACPMember(doc *clidoc.Doc, st *state, block []parse.Line, seen map[*swtele.AggMember]bool) {
	name := longName(lacpHeader.FindStringSubmatch(block[0].Text)[1])
	doc.Mark(block[0])
	var p lacpPort
	p.local.state, p.peer.state = map[string]bool{}, map[string]bool{}
	valid := true
	for _, l := range block[1:] {
		if p.read(strings.Join(strings.Fields(l.Text), " "), name) {
			doc.Mark(l)
		} else {
			valid = false
		}
	}
	a := st.dev.Aggregate(p.group)
	m := clidoc.LACPMember(a, name)
	if m != nil && seen[m] {
		m.Flags, m.PartnerFlags, m.PartnerID, m.LocalPort, m.PartnerPort = "", "", "", "", ""
		valid = false
	}
	if m != nil {
		seen[m] = true
	}
	if !valid || m == nil || !p.local.consistent() || !p.peer.consistent() || a.SystemID != "" && p.local.system != "" && a.SystemID != p.local.system {
		doc.Issue(clidoc.IssueMismatch, &block[0])
		return
	}
	if p.local.system != "" {
		a.SystemID = p.local.system
	}
	m.Flags, m.PartnerFlags = p.local.bits, p.peer.bits
	m.LocalPort, m.PartnerPort, m.PartnerID = p.local.index, p.peer.index, p.peer.system
}
