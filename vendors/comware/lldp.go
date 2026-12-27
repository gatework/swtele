package comware

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

// decodeLLDPList counts rows for the verbose cross-check. The shared probe
// supplies an independent count for the layouts it supports. Some devices
// wrap a full system-name or chassis cell onto the next line in its column.
func decodeLLDPList(doc *clidoc.Doc, st *state) {
	var body strings.Builder
	local, chassis, portID := -1, -1, -1
	nameWrap, chassisWrap := false, false
	rows := 0
	for _, line := range doc.Lines {
		text := line.Text
		body.WriteString(text)
		body.WriteByte('\n')
		switch {
		case lldpListLegend.MatchString(text):
		case lldpListHead.MatchString(text):
			header := strings.ToLower(text)
			local = strings.Index(header, "local")
			chassis = strings.Index(header, "chassis id")
			portID = strings.Index(header, "port id")
			nameWrap, chassisWrap = false, false
		case local >= 0 && len(text) > local && lldpLocal.MatchString(text[local:]):
			rows++
			nameWrap = fullCell(text, local)
			chassisWrap = fullCell(text, portID)
		case local > 0 && listContinuation(text, local, chassis, portID, nameWrap, chassisWrap):
			nameWrap, chassisWrap = fullCell(text, local), fullCell(text, portID)
		default:
			nameWrap, chassisWrap = false, false
			continue
		}
		doc.Mark(line)
	}
	if local >= 0 {
		st.lldpListed = swtele.Some(rows)
		if p, ok := profiles.Neighbor("h3c"); ok {
			if ns, err := p.Parse(body.String()); err == nil {
				mismatch(doc, "lldp list rows", len(ns), rows)
			}
		}
	}
	// The list proves an empty table, but only detail supplies neighbor
	// records. Keep its syntax report independent of model completeness.
	if !st.hasLLDPDetail && (local < 0 || rows > 0) {
		st.dev.Observe(swtele.DimNeighbors, evidence.StatusPartial,
			evidence.Issue{Code: "missing_neighbor_detail", Source: &doc.Source})
	}
}

// fullCell tests the last occupied position before the inter-column space.
func fullCell(text string, end int) bool {
	return end >= 2 && len(text) >= end-1 && text[end-2] != ' '
}

func listContinuation(text string, local, chassis, portID int, nameWrap, chassisWrap bool) bool {
	if (!nameWrap && !chassisWrap) || chassis <= local || portID <= chassis || len(text) >= portID {
		return false
	}
	cell := func(start, end int) string { return strings.TrimSpace(text[min(start, len(text)):min(end, len(text))]) }
	name, id := cell(0, local), cell(chassis, portID)
	return cell(local, chassis) == "" && (name != "" || id != "") &&
		(name == "" || nameWrap) && (id == "" || chassisWrap)
}

var (
	lldpListLegend = regexp.MustCompile(`(?i)^\s*(?:Chassis ID\s*:\s*\*|#|Default)\s+--\s+--\s+Nearest (?:nonTPMR |customer )?bridge neighbor\s*$`)
	lldpLocal      = regexp.MustCompile(`^(?:GE|XGE|FGE|HGE|WGE|SGE|MGE|M-GE|BAGG|RAGG)\d+(?:/\d+)+\s+\S+\s+\S+`)
	lldpListHead   = regexp.MustCompile(`(?i)^(?:System Name\s+)?(?:Local Interface|LocalIf)\s.*(?:Chassis ID|chassis ID).*Port ID`)
	lldpPort       = regexp.MustCompile(`^LLDP neighbor-information of port (\d+)\[(\S+)\]:\s*$`)
	lldpAgent      = regexp.MustCompile(`^LLDP agent (\S+):\s*$`)
	lldpKV         = regexp.MustCompile(`^ (\S[^:]*?)\s*:\s?(.*)$`)
	lldpCont       = regexp.MustCompile(`^\s{3,}\S`)
	lldpTLV        = regexp.MustCompile(`^\s*(?:TLV OUI|TLV subtype|Index|TLV information)\s*:`)
)

func decodeLLDPVerbose(doc *clidoc.Doc, st *state) {
	var (
		cur     *swtele.Neighbor
		local   string
		lastKey string
		verbose []swtele.Neighbor
	)
	flush := func() {
		if cur != nil {
			verbose = append(verbose, *cur)
			cur = nil
		}
	}
	for _, l := range doc.Lines {
		text := l.Text
		switch {
		case lldpPort.MatchString(text):
			flush()
			m := lldpPort.FindStringSubmatch(text)
			local, lastKey = m[2], ""
			if i := port(st, local); !i.Index.OK {
				i.Index = clidoc.Int(m[1])
			}
		case lldpAgent.MatchString(text):
			flush()
			lastKey = ""
			agent := lldpAgent.FindStringSubmatch(text)[1]
			cur = &swtele.Neighbor{LocalPort: local, Protocol: "lldp"}
			if agent != "nearest-bridge" {
				cur.Protocol = "lldp-" + agent
			}
		case cur != nil && lldpCont.MatchString(text):
			if !lldpContinuation(cur, lastKey, strings.TrimSpace(text)) {
				continue
			}
		case cur != nil && lldpKV.MatchString(text):
			m := lldpKV.FindStringSubmatch(text)
			lastKey = strings.ToLower(m[1])
			if !lldpKnown(lastKey) {
				lastKey = ""
				continue
			}
			if lastKey == "lldp neighbor index" && (cur.ChassisID != "" || cur.System != "") {
				// another neighbor on the same port and agent
				proto := cur.Protocol
				flush()
				cur = &swtele.Neighbor{LocalPort: local, Protocol: proto}
			}
			lldpField(cur, lastKey, strings.TrimSpace(m[2]))
		case cur != nil && strings.HasPrefix(text, "  ") && lldpSubfield(lastKey, strings.TrimSpace(text)):
		default:
			continue
		}
		doc.Mark(l)
	}
	flush()
	st.dev.Neighbors = append(st.dev.Neighbors, verbose...)
	if count, ok := st.lldpListed.Get(); ok {
		mismatch(doc, "lldp neighbors", count, len(verbose))
	}
}

func lldpContinuation(cur *swtele.Neighbor, lastKey, value string) bool {
	switch lastKey {
	case "system description":
		cur.SysDesc = strings.TrimSpace(cur.SysDesc + "\n" + value)
	case "system capabilities supported", "system capabilities enabled":
		if !lldpCapability.MatchString(value) {
			return false
		}
		lldpField(cur, lastKey, value)
	case "system name", "port description":
		if strings.Contains(value, ":") {
			return false
		}
		if lastKey == "system name" {
			cur.System += value
		} else {
			cur.PortDesc = strings.TrimSpace(cur.PortDesc + " " + value)
		}
	default:
		return lldpSubfield(lastKey, value)
	}
	return true
}

// Alongside the modeled TLVs, Comware prints IEEE 802.1/802.3, LLDP-MED
// and DCBX fields. Match their field names, so a new TLV remains unparsed.
func lldpKnown(key string) bool {
	switch key {
	case "lldp neighbor index", "update time", "chassis type", "chassis id", "port id type", "port id",
		"time to live", "port description", "system name", "system description", "system capabilities supported",
		"system capabilities enabled", "management address", "management address type", "management address interface type",
		"management address interface id", "management address oid", "port vlan id(pvid)",
		"auto-negotiation supported", "auto-negotiation enabled", "opermau", "link aggregation supported",
		"link aggregation enabled", "aggregation port id", "maximum frame size", "device class",
		"power port class", "pse power supported", "pse power enabled", "pse pairs control ability",
		"power pairs", "port power classification", "port available power value", "power type", "power source",
		"power priority", "pd requested power value", "pse allocated power value", "poe pse power source",
		"port pse priority", "poe pd power source", "port pd priority", "unknown organizationally-defined tlv",
		"media policy type", "unknown policy", "vlan tagged", "media policy vlan id", "media policy l2 priority",
		"media policy dscp", "hardwarerev", "firmwarerev", "softwarerev", "serialnum", "manufacturer name",
		"model name", "asset tracking identifier", "port and protocol vlan id(ppvid)", "port and protocol vlan supported",
		"port and protocol vlan enabled", "dcbx control info", "dcbx pfc info", "dcbx app info",
		"dcbx ets info", "dcbx ets configuration info", "pd requested power value mode a", "pd requested power value mode b",
		"pse allocated power value alternative a", "pse allocated power value alternative b", "pse powering status",
		"pd powered status", "pse power pairs ext", "dual-signature power class ext mode a",
		"dual-signature power class ext mode b", "power class ext", "power type ext", "pd load",
		"pse maximum available power", "autoclass support", "autoclass completed", "autoclass request":
		return true
	}
	vlan, ok := strings.CutPrefix(key, "vlan name of vlan ")
	return ok && clidoc.Int(vlan).OK
}

var (
	lldpCapability = regexp.MustCompile(`(?i)^[a-z][a-z -]*(?:,\s*[a-z][a-z -]*)*,?$`)
	lldpHex        = regexp.MustCompile(`(?i)^(?:[0-9a-f]{2,8}\s+)*[0-9a-f]{2,8}$`)
	dcbxField      = regexp.MustCompile(`(?i)^(?:Oper version|Sequence number|Acknowledge number|Number of traffic classes supported|Willing|CBS|Max TCs|Value of MBC)\s*:`)
	dcbxRow        = regexp.MustCompile(`(?i)^(?:[0-9]+\s+[0-9]+\s+[0-9]+(?:\s+ETS)?|(?:[a-z0-9]{2}-[01]\s*){8}|\S+(?:\s+\S+)?\s+Local priority\s+Percentage(?:\s+TSA)?|Selected field\s+Protocol ID\s+.+|(?:App protocol|Ethertype|TCP or UDP port)\s+\S+\s+\S+)$`)
)

func lldpSubfield(parent, text string) bool {
	switch parent {
	case "unknown organizationally-defined tlv":
		return lldpTLV.MatchString(text) || lldpHex.MatchString(text)
	case "dcbx control info", "dcbx pfc info", "dcbx app info", "dcbx ets info", "dcbx ets configuration info":
		return dcbxField.MatchString(text) || dcbxRow.MatchString(text)
	}
	return false
}

func lldpField(n *swtele.Neighbor, key, value string) {
	if clidoc.Null(value) {
		return
	}
	switch key {
	case "chassis id":
		n.ChassisID = value
		if mac, err := swtele.ParseMAC(value); err == nil {
			n.ChassisMAC = mac
		}
	case "port id":
		n.Port = value
	case "port description":
		n.PortDesc = value
	case "system name":
		n.System = value
	case "system description":
		n.SysDesc = value
	case "system capabilities enabled":
		for c := range strings.SplitSeq(value, ",") {
			if c = strings.TrimSpace(c); c != "" {
				n.Capabilities = append(n.Capabilities, c)
			}
		}
	case "management address":
		if a, err := netip.ParseAddr(value); err == nil && !n.MgmtAddr.IsValid() {
			n.MgmtAddr = a
		}
	case "pse powering status":
		n.Power.PSEState = value
	case "pd powered status":
		n.Power.PDState = value
	case "pd requested power value":
		n.Power.Requested = value
	case "pse allocated power value":
		n.Power.Allocated = value
	case "port vlan id(pvid)":
		n.PVID = clidoc.Int(value)
	}
}
