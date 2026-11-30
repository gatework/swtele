package nxos

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/netops/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	lldpStart  = regexp.MustCompile(`^Chassis id: (.*)$`)
	lldpKV     = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 /()\[\]:-]*?)\s*:\s?(.*)$`)
	lldpLegend = regexp.MustCompile(`^(?:\[Vlan ID: Vlan Name\]|Capability codes:|\s+\([A-Z]\) |Device ID\s+Local Intf)`)
)

func decodeLLDP(doc *clidoc.Doc, st *state) {
	pre, blocks := doc.Blocks(lldpStart.MatchString)
	for _, l := range pre {
		if blank(l.Text) || lldpLegend.MatchString(l.Text) {
			doc.Mark(l)
		}
	}
	count := 0
	for _, block := range blocks {
		n := swtele.Neighbor{Protocol: "lldp"}
		inDesc := false
		for _, l := range block {
			text := l.Text
			if lldpLegend.MatchString(text) || blank(text) {
				doc.Mark(l)
				continue
			}
			if strings.HasPrefix(text, "Time remaining:") {
				inDesc = false
			}
			if inDesc {
				n.SysDesc += "\n" + strings.TrimSpace(text)
				doc.Mark(l)
				continue
			}
			m := lldpKV.FindStringSubmatch(text)
			if m == nil {
				continue
			}
			key := strings.ToLower(m[1])
			if lldpField(&n, key, strings.TrimSpace(m[2])) {
				inDesc = key == "system description"
				doc.Mark(l)
			}
		}
		if n.LocalPort != "" {
			count++
			port(st, n.LocalPort)
			st.dev.Neighbors = append(st.dev.Neighbors, n)
		}
	}
	doc.CheckCount("Total entries displayed", count)
}

// lldpField reports whether the field belongs to a known LLDP TLV.
func lldpField(n *swtele.Neighbor, key, value string) bool {
	switch key {
	case "chassis id":
		n.ChassisID = value
		n.ChassisMAC, _ = swtele.ParseMAC(value)
	case "port id":
		n.Port = value
	case "local port id":
		n.LocalPort = longName(value)
	case "port description":
		n.PortDesc = nonNull(value)
	case "system name":
		n.System = nonNull(value)
	case "system description":
		n.SysDesc = value
	case "enabled capabilities":
		for c := range strings.SplitSeq(value, ",") {
			if c = strings.TrimSpace(c); c != "" {
				n.Capabilities = append(n.Capabilities, c)
			}
		}
	case "management address":
		if a, err := netip.ParseAddr(value); err == nil {
			n.MgmtAddr = a
		}
	case "vlan id":
		n.PVID = clidoc.Int(value)
	case "time remaining", "system capabilities", "system uuid", "management address ipv6", "max frame size",
		"vlan name tlv", "link aggregation tlv", "capability", "status", "link agg id":
	default:
		return false
	}
	return true
}

func nonNull(s string) string {
	if clidoc.Null(s) || strings.EqualFold(s, "not advertised") || s == "null" {
		return ""
	}
	return s
}

var (
	cdpStart  = regexp.MustCompile(`^Device ID:\s*(.*)$`)
	cdpIntf   = regexp.MustCompile(`^Interface: (\S+), Port ID \(outgoing port\): (\S+)`)
	cdpPlat   = regexp.MustCompile(`^Platform: ([^,]+),\s*Capabilities: (.*)$`)
	cdpAddr   = regexp.MustCompile(`^\s+IPv4 Address: (\S+)`)
	cdpSerial = regexp.MustCompile(`^(.*?)\(([A-Z0-9]+)\)$`)
)

// decodeCDP adds CDP neighbors: they carry the platform LLDP lacks, and
// cover ports where LLDP is off.
func decodeCDP(doc *clidoc.Doc, st *state) {
	pre, blocks := doc.Blocks(cdpStart.MatchString)
	count := 0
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
		count++
		port(st, n.LocalPort)
		if merged := mergeCDP(st.dev, n); !merged {
			st.dev.Neighbors = append(st.dev.Neighbors, n)
		}
	}
	doc.CheckCount("Total cdp entries displayed", count)
}

func cdpNeighbor(doc *clidoc.Doc, block []parse.Line) swtele.Neighbor {
	n := swtele.Neighbor{Protocol: "cdp"}
	id := strings.TrimSpace(cdpStart.FindStringSubmatch(block[0].Text)[1])
	if m := cdpSerial.FindStringSubmatch(id); m != nil {
		id = m[1]
	}
	n.System = id
	doc.Mark(block[0])
	mgmt, version := false, false
	for _, l := range block[1:] {
		text := l.Text
		label, value, _ := clidoc.Label(text)
		switch {
		case blank(text), clidoc.Rule(text):
		case cdpIntf.MatchString(text):
			m := cdpIntf.FindStringSubmatch(text)
			n.LocalPort, n.Port = longName(m[1]), m[2]
		case cdpPlat.MatchString(text):
			m := cdpPlat.FindStringSubmatch(text)
			n.Platform = strings.TrimSpace(m[1])
			n.Capabilities = strings.Fields(m[2])
		case cdpAddr.MatchString(text):
			a, err := netip.ParseAddr(cdpAddr.FindStringSubmatch(text)[1])
			if err != nil {
				continue
			}
			if mgmt || !n.MgmtAddr.IsValid() {
				n.MgmtAddr = a
			}
		default:
			switch strings.ToLower(label) {
			case "system name":
				if value != "" {
					n.System = value
				}
			case "mgmt address(es)":
				mgmt = true
			case "version":
				version = true
			case "advertisement version":
				version = false
			case "interface address(es)", "holdtime", "duplex", "mtu", "native vlan",
				"physical location", "local interface mac", "remote interface mac", "dc_uuid":
			default:
				if !version {
					continue
				}
				// The neighbor supplies its own software version paragraph.
			}
		}
		doc.Mark(l)
	}
	return n
}

// mergeCDP fills the platform of the LLDP neighbor on the same port and
// remote port; it reports whether one was found.
func mergeCDP(dev *swtele.Device, cdp swtele.Neighbor) bool {
	for i := range dev.Neighbors {
		n := &dev.Neighbors[i]
		if n.Protocol != "lldp" || swtele.InterfaceKey(n.LocalPort) != swtele.InterfaceKey(cdp.LocalPort) ||
			swtele.InterfaceKey(n.Port) != swtele.InterfaceKey(cdp.Port) {
			continue
		}
		n.Platform = cdp.Platform
		if !n.MgmtAddr.IsValid() {
			n.MgmtAddr = cdp.MgmtAddr
		}
		return true
	}
	return false
}
