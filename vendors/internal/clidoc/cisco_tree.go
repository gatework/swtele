package clidoc

import (
	"regexp"
	"strings"

	"github.com/gatework/swtele"
)

var (
	ciscoScope    = regexp.MustCompile(`^(VLAN|MST)([0-9]{1,4})$`)
	ciscoTreeInfo = regexp.MustCompile(`^(?:Root ID |Bridge ID |Priority |Address |Cost |Port |Hello Time |Aging Time |Forward Delay |Max Age |This bridge is the root$)`)
	ciscoTreePort = regexp.MustCompile(`^(\S+) (Root|Altn|Desg|Back|Mstr|Boun|Disb) (FWD|BLK|DIS|LRN|LIS) \d+ \d+\.\d+(?: .*)?$`)
	treeState     = map[string]string{"FWD": "forwarding", "BLK": "blocking", "DIS": "disabled", "LRN": "learning", "LIS": "listening"}
)

type ciscoTree struct {
	rows            TreeRows
	scope, mode     string
	id              int
	header, hasPort bool
}

func (t *ciscoTree) read(text string, longName func(string) string) bool {
	if text == "" || Rule(text) {
		return true
	}
	if h := ciscoScope.FindStringSubmatch(text); h != nil {
		if t.scope != "" && !t.hasPort {
			return false
		}
		t.scope, t.id, t.mode, t.header, t.hasPort = h[1], Int(h[2]).V, "", false, false
		return true
	}
	if !t.header {
		return t.preamble(text)
	}
	fields := ciscoTreePort.FindStringSubmatch(text)
	if fields == nil || strings.Contains(text, "*") {
		return false
	}
	t.hasPort = true
	return t.rows.Add(t.mode, t.id, swtele.STPPort{Port: longName(fields[1]), Role: fields[2], State: treeState[fields[3]]})
}

func (t *ciscoTree) preamble(text string) bool {
	switch {
	case t.scope == "":
		return false
	case text == "Interface Role Sts Cost Prio.Nbr Type":
		t.header = t.mode != ""
		return t.header
	case t.mode != "":
		return ciscoTreeInfo.MatchString(text)
	case t.scope == "MST" && text == "Spanning tree enabled protocol mstp":
		t.mode = "mstp"
	case t.scope == "VLAN" && text == "Spanning tree enabled protocol rstp":
		t.mode = "rapid-pvst"
	case t.scope == "VLAN" && text == "Spanning tree enabled protocol ieee":
		t.mode = "pvst"
	default:
		return false
	}
	return true
}

// CiscoSpanningTree reads the VLAN or MST section before each port table.
// An RSTP protocol line under VLANnnnn is per VLAN, not a single global tree.
func (d *Doc) CiscoSpanningTree(stp *swtele.STP, longName func(string) string) {
	var t ciscoTree
	valid := true
	for _, l := range d.Lines {
		if t.read(strings.Join(strings.Fields(l.Text), " "), longName) {
			d.Mark(l)
		} else {
			valid = false
		}
	}
	t.rows.Commit(d, stp, valid && t.hasPort)
}
