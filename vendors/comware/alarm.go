package comware

import (
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	alarmLocationHead = regexp.MustCompile(`^Chassis\s+Slot\s+CPU\s+Level\s+Info$`)
	alarmLocation     = regexp.MustCompile(`^(\d+|-)\s+(\d+|-)\s+(\d+|-)\s+(\w+)\s+(.+)$`)
	alarmActiveHead   = regexp.MustCompile(`^Seq\s+Level\s+Time\s+Info$`)
	alarmActive       = regexp.MustCompile(`^(\d+)\s+(\w+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+(.+)$`)
)

func decodeAlarms(doc *clidoc.Doc, st *state) {
	var location, active bool
	for _, line := range doc.Lines {
		text := strings.TrimSpace(line.Text)
		switch {
		case alarmLocationHead.MatchString(text):
			location, active = true, false
		case alarmActiveHead.MatchString(text):
			location, active = false, true
		case strings.TrimSuffix(text, ".") == "No alarm information":
		case location && alarmLocation.MatchString(text):
			m := alarmLocation.FindStringSubmatch(text)
			u := swtele.Unit{Chassis: clidoc.Int(m[1]).Or(0), Slot: clidoc.Int(m[2]).Or(0), CPU: clidoc.Int(m[3]).Or(0)}
			st.dev.System.Alarms = append(st.dev.System.Alarms, swtele.Alarm{Unit: u, Level: m[4], Text: m[5]})
		case active && alarmActive.MatchString(text):
			m := alarmActive.FindStringSubmatch(text)
			at := clidoc.Timestamp(m[3], st.loc)
			if !at.OK {
				continue
			}
			st.dev.System.Alarms = append(st.dev.System.Alarms, swtele.Alarm{Sequence: clidoc.Int(m[1]), Level: m[2], At: at, Text: m[4]})
		default:
			continue
		}
		doc.Mark(line)
	}
}
