package clidoc

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/swtele"
)

var defaultLocation = time.FixedZone("UTC+8", 8*60*60)

// DeviceLocation supplies the configured zone for local timestamps. Its
// UTC+8 default matches the command-line collector.
func DeviceLocation(loc *time.Location) *time.Location {
	if loc != nil {
		return loc
	}
	return defaultLocation
}

// ClockTime parses the complete printed date in its device timezone. A named
// zone unknown to Go must never silently acquire a zero UTC offset.
func ClockTime(layout, text string, loc *time.Location) swtele.Opt[time.Time] {
	if loc == nil {
		return swtele.Opt[time.Time]{}
	}
	t, err := time.ParseInLocation(layout, text, loc)
	if err != nil {
		return swtele.Opt[time.Time]{}
	}
	return swtele.Some(t.UTC())
}

// ClockZone resolves explicitly printed timezone names. Ambiguous CST uses the
// configured device location; the spelling alone cannot distinguish China from US Central.
func ClockZone(name string, loc *time.Location) *time.Location {
	switch strings.ToUpper(name) {
	case "UTC", "GMT":
		return time.UTC
	case "BEIJING", "CHINA", "BJ+8":
		return defaultLocation
	case "", "CST":
		return loc
	}
	if loc != nil && name == loc.String() {
		return loc
	}
	return nil
}

// ClockOffset parses a signed hh:mm[:ss] displacement as printed by the device.
func ClockOffset(sign, text string) *time.Location {
	fields := strings.Split(text, ":")
	if len(fields) != 2 && len(fields) != 3 {
		return nil
	}
	var parts [3]int
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n > 59 || i == 0 && n > 14 {
			return nil
		}
		parts[i] = n
	}
	n := parts[0]*3600 + parts[1]*60 + parts[2]
	if n > 14*3600 {
		return nil
	}
	switch sign {
	case "-", "minus":
		n = -n
	case "+", "add":
	default:
		return nil
	}
	return time.FixedZone("device", n)
}

// CiscoClock reads the IOS and NX-OS time, followed optionally by time source.
func CiscoClock(doc *Doc, sys *swtele.System, loc *time.Location) {
	found := false
	for _, l := range doc.Lines {
		line := strings.TrimSpace(l.Text)
		if source, ok := strings.CutPrefix(line, "Time source is "); ok {
			switch source {
			case "NTP", "user configuration", "hardware calendar", "calendar":
				doc.Mark(l)
			}
			continue
		}
		f := strings.Fields(strings.TrimLeft(line, ".*"))
		if len(f) != 6 {
			continue
		}
		v := ClockTime("15:04:05 Mon Jan 2 2006", f[0]+" "+strings.Join(f[2:], " "), ClockZone(f[1], loc))
		if v.OK {
			found = true
			sys.Clock = v
			doc.Mark(l)
		}
	}
	if !found {
		doc.Issue(IssueValue, nil)
	}
}

// Stratum parses an NTP stratum, including 16 (unsynchronized).
func Stratum(text string) swtele.Opt[int] {
	n := Int(text)
	if !n.OK || n.V < 0 || n.V > 16 {
		return swtele.Opt[int]{}
	}
	return n
}

// Decimals validates all cells as finite numbers.
func Decimals(fields []string) bool {
	for _, f := range fields {
		v, err := strconv.ParseFloat(f, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	return true
}
