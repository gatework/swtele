package clidoc

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/swtele"
)

// nulls are the cell spellings for "not reported".
var nulls = map[string]bool{"": true, "-": true, "--": true, "---": true, "n/a": true, "na": true, "overflow": true, "unknown": true}

// Null reports a cell that means "not reported".
func Null(s string) bool { return nulls[strings.ToLower(strings.TrimSpace(s))] }

// CiscoPortStatus fills missing state from the Status column shared by IOS
// and NX-OS. Conflicting detail from show interface takes precedence.
// An unfamiliar status stays unconsumed so the command reports partial coverage.
func CiscoPortStatus(i *swtele.Interface, status string) bool {
	oper, cause := swtele.StateDown, swtele.CauseNone
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "connected":
		oper = swtele.StateUp
	case "monitoring":
		oper = swtele.StateMonitoring
	case "down":
	case "notconnec", "notconnect":
		cause = swtele.CauseNotConnected
	case "disabled":
		cause = swtele.CauseAdmin
	case "xcvrabsen", "sfpabsent":
		cause = swtele.CauseNoXcvr
	case "suspnd", "suspended", "nooperme", "noopermem":
		cause = swtele.CauseSuspended
	case "err-disabled", "errdisable":
		cause = swtele.CauseErrDisabled
	default:
		return Null(status)
	}
	if i.Oper == swtele.StateUnknown {
		i.Oper = oper
	}
	if i.Oper == oper && i.DownCause == swtele.CauseNone && (cause != swtele.CauseAdmin || i.Admin != swtele.StateUp) {
		i.DownCause = cause
		if cause == swtele.CauseAdmin {
			i.Admin = swtele.StateDown
		}
	}
	return true
}

// Uint parses a non-negative count; null spellings are absent.
func Uint(s string) swtele.Opt[uint64] {
	s = strings.TrimSpace(s)
	if Null(s) {
		return swtele.Opt[uint64]{}
	}
	v, err := strconv.ParseUint(strings.ReplaceAll(s, ",", ""), 10, 64)
	if err != nil {
		return swtele.Opt[uint64]{}
	}
	return swtele.Some(v)
}

// Int parses an integer; null spellings are absent.
func Int(s string) swtele.Opt[int] {
	s = strings.TrimSpace(s)
	if Null(s) {
		return swtele.Opt[int]{}
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return swtele.Opt[int]{}
	}
	return swtele.Some(v)
}

// Float parses a decimal, tolerating a trailing unit or percent sign
// ("35", "62.8%", "-2.31", "28.12 C", "126 W").
func Float(s string) swtele.Opt[float64] {
	s = strings.TrimSpace(s)
	if Null(s) {
		return swtele.Opt[float64]{}
	}
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == '.' || s[end] == '-' || s[end] == '+') {
		end++
	}
	v, err := strconv.ParseFloat(s[:end], 64)
	if err != nil {
		return swtele.Opt[float64]{}
	}
	return swtele.Some(v)
}

var speedPattern = regexp.MustCompile(`(?i)^(\d+(?:\.\d+)?)\s*([kmgt])(?:b(?:ps|/s)?|bit/s)?`)

// Speed parses "1G(a)", "2.5G", "100M", "10Gbps", "25 Gb/s", "1000" (Mb/s)
// into bit/s; "auto" and nulls are absent.
func Speed(s string) swtele.Opt[uint64] {
	s = strings.TrimSpace(s)
	if m := speedPattern.FindStringSubmatch(s); m != nil {
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			return swtele.Opt[uint64]{}
		}
		mult := map[string]float64{"k": 1e3, "m": 1e6, "g": 1e9, "t": 1e12}[strings.ToLower(m[2])]
		return swtele.Some(uint64(v * mult))
	}
	if v, err := strconv.ParseUint(s, 10, 64); err == nil {
		return swtele.Some(v * 1_000_000)
	}
	return swtele.Opt[uint64]{}
}

var (
	clockPattern = regexp.MustCompile(`^(?:(\d+)(?:d|\s+days?,\s*))?(\d+):([0-5]\d):([0-5]\d)$`)
	durationPart = regexp.MustCompile(`^(\d+)\s*(years?|weeks?|days?|hours?|minutes?|mins?|seconds?|secs?|[ywdhms])`)
)

var durationUnits = map[byte]time.Duration{
	'y': 365 * 24 * time.Hour, 'w': 7 * 24 * time.Hour, 'd': 24 * time.Hour,
	'h': time.Hour, 'm': time.Minute, 's': time.Second,
}

// Duration parses whole durations in vendor word, compact and day-plus-clock forms.
// An incomplete, negative or overflowing value cannot establish an uptime.
func Duration(s string) swtele.Opt[time.Duration] {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "kernel uptime is ")
	if s == "" {
		return swtele.Opt[time.Duration]{}
	}
	var total time.Duration
	add := func(digits string, unit time.Duration) bool {
		n, err := strconv.ParseInt(digits, 10, 64)
		if err != nil || n > int64((math.MaxInt64-total)/unit) {
			return false
		}
		total += time.Duration(n) * unit
		return true
	}
	if m := clockPattern.FindStringSubmatch(s); m != nil {
		for i, unit := range []time.Duration{24 * time.Hour, time.Hour, time.Minute, time.Second} {
			if m[i+1] != "" && !add(m[i+1], unit) {
				return swtele.Opt[time.Duration]{}
			}
		}
		return swtele.Some(total)
	}
	s = strings.ReplaceAll(s, "(s)", "s")
	for s != "" {
		m := durationPart.FindStringSubmatch(s)
		if m == nil || !add(m[1], durationUnits[m[2][0]]) {
			return swtele.Opt[time.Duration]{}
		}
		s = strings.TrimLeft(s[len(m[0]):], ", \t")
		s = strings.TrimPrefix(s, "and ")
	}
	return swtele.Some(total)
}

func atoi(s string) int {
	v, _ := strconv.Atoi(s)
	return v
}

var zonePattern = regexp.MustCompile(`([+-])(\d{1,2}):(\d{2})(?::(\d{2}))?$`)

// Timestamp parses "2023-10-18 10:46:00" followed by an optional zone
// name and offset ("beijing+08:00:00", "BJ+8+08:00:00"). Without an offset
// the device-local time is assumed to be in loc.
func Timestamp(s string, loc *time.Location) swtele.Opt[time.Time] {
	s = strings.TrimSpace(s)
	if len(s) < 19 {
		return swtele.Opt[time.Time]{}
	}
	base, zone := s[:19], strings.TrimSpace(s[19:])
	if m := zonePattern.FindStringSubmatch(zone); m != nil {
		off := atoi(m[2])*3600 + atoi(m[3])*60
		if m[1] == "-" {
			off = -off
		}
		loc = time.FixedZone("device", off)
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", base, loc)
	if err != nil {
		return swtele.Opt[time.Time]{}
	}
	return swtele.Some(t.UTC())
}
