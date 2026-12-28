package clidoc

import (
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/swtele"
)

var clearMarker = regexp.MustCompile(`(?i)^last clearing of (?:"show interfaces?" )?counters:?\s+(.+)$`)

// CounterClear captures explicit counter resets even if subsequent traffic
// has already driven counters past the previous sample. An unsupported local
// timestamp cannot be converted to elapsed time using the management clock.
func (d *Doc) CounterClear(line parse.Line, c *swtele.Counters) bool {
	text := strings.TrimSpace(line.Text)
	const prefix = "Last clearing"
	if len(text) < len(prefix) || !strings.EqualFold(text[:len(prefix)], prefix) {
		return false
	}
	m := clearMarker.FindStringSubmatch(text)
	switch {
	case m == nil || c.SinceClear.OK || c.NeverCleared:
		d.Degrade(swtele.DimCounters, IssueValue, &line)
	case strings.EqualFold(m[1], "never"):
		c.NeverCleared = true
	default:
		c.SinceClear = Duration(m[1])
		if !c.SinceClear.OK {
			d.Degrade(swtele.DimCounters, IssueValue, &line)
		}
	}
	return true
}
