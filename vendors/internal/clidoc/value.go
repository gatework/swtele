package clidoc

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/swtele"
)

// nulls are the cell spellings for "not reported".
var nulls = map[string]bool{"": true, "-": true, "--": true, "---": true, "n/a": true, "na": true, "overflow": true, "unknown": true}

// Null reports a cell that means "not reported".
func Null(s string) bool { return nulls[strings.ToLower(strings.TrimSpace(s))] }

// CiscoPortStatus fills missing state from the Status column shared by IOS
// and NX-OS. Conflicting detail from show interface takes precedence.
// An unfamiliar status stays unconsumed so the command reports partial coverage.
func (d *Doc) CiscoPortStatus(i *swtele.Interface, line parse.Line, status string) bool {
	admin := swtele.StateUnknown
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
		admin, cause = swtele.StateDown, swtele.CauseAdmin
	case "xcvrabsen", "sfpabsent":
		cause = swtele.CauseNoXcvr
	case "suspnd", "suspended", "nooperme", "noopermem":
		cause = swtele.CauseSuspended
	case "err-disabled", "errdisable":
		cause = swtele.CauseErrDisabled
	default:
		return Null(status)
	}
	if !d.InterfaceSummary(i, line, admin, oper) {
		return true
	}
	if i.Oper == swtele.StateUnknown {
		i.Oper = oper
	}
	if i.DownCause == swtele.CauseNone {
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
	if strings.Contains(s, ",") {
		first := true
		for group := range strings.SplitSeq(s, ",") {
			if len(group) > 3 || len(group) == 0 || !first && len(group) != 3 {
				return swtele.Opt[uint64]{}
			}
			first = false
		}
		s = strings.ReplaceAll(s, ",", "")
	}
	v, err := strconv.ParseUint(s, 10, 64)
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
	switch strings.ToLower(strings.TrimSpace(s[end:])) {
	case "", "%", "c", "°c", "v", "ma", "dbm", "mw", "w", "nm":
	default:
		return swtele.Opt[float64]{}
	}
	return decimal(s[:end])
}

// DOMValues parses a diagnostic row before the vendor commits any fields.
// Rows contain at most five readings (or one reading and four thresholds).
// A printed placeholder is absent, but an invalid number invalidates the row.
func DOMValues(cells ...string) ([5]swtele.Opt[float64], bool) {
	var row [5]swtele.Opt[float64]
	if len(cells) == 0 || len(cells) > len(row) {
		return row, false
	}
	for i, cell := range cells {
		if Null(cell) {
			continue
		}
		row[i] = Float(cell)
		if !row[i].OK {
			return [5]swtele.Opt[float64]{}, false
		}
	}
	return row, true
}

func decimal(s string) swtele.Opt[float64] {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(v, 0) || math.IsNaN(v) {
		return swtele.Opt[float64]{}
	}
	return swtele.Some(v)
}

// Speed parses "1G(a)", "2.5G", "100M", "10Gbps", "25 Gb/s", "1000" (Mb/s)
// into bit/s; "auto" and nulls are absent.
func Speed(s string) swtele.Opt[uint64] {
	s = strings.TrimSpace(s)
	suffix := strings.TrimLeft(s, "0123456789.")
	whole, fraction, dotted := strings.Cut(s[:len(s)-len(suffix)], ".")
	if whole == "" || dotted && (fraction == "" || suffix == "") {
		return swtele.Opt[uint64]{}
	}
	mult := speedScale(suffix)
	n, err := strconv.ParseUint(whole, 10, 64)
	if mult == 0 || err != nil {
		return swtele.Opt[uint64]{}
	}
	// Accumulate exact decimal places down to one bit/s. Extra zeros
	// are harmless, but a nonzero sub-bit digit must not be rounded.
	scale := mult
	var tail uint64
	for _, digit := range strings.TrimRight(fraction, "0") {
		scale /= 10
		if scale == 0 || digit < '0' || digit > '9' {
			return swtele.Opt[uint64]{}
		}
		tail += uint64(digit-'0') * scale
	}
	if n == 0 && tail == 0 || n > (math.MaxUint64-tail)/mult {
		return swtele.Opt[uint64]{}
	}
	return swtele.Some(n*mult + tail)
}

func speedScale(suffix string) uint64 {
	if suffix == "" {
		return 1e6
	}
	suffix = strings.TrimLeft(suffix, " \t\r\n\f")
	if len(suffix) == 0 {
		return 0
	}
	unit := suffix[1:]
	switch {
	case strings.HasSuffix(unit, "*"):
		unit = strings.TrimSuffix(unit, "*")
	case len(unit) >= 3 && strings.EqualFold(unit[len(unit)-3:], "(a)"):
		unit = unit[:len(unit)-3]
	}
	if unit != "" && !strings.EqualFold(unit, "b") && !strings.EqualFold(unit, "bps") && !strings.EqualFold(unit, "b/s") && !strings.EqualFold(unit, "bit/s") {
		return 0
	}
	switch suffix[0] {
	case 'k', 'K':
		return 1e3
	case 'm', 'M':
		return 1e6
	case 'g', 'G':
		return 1e9
	case 't', 'T':
		return 1e12
	}
	return 0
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

var zonePattern = regexp.MustCompile(`([+-])(\d{1,2}:\d{2}(?::\d{2})?)$`)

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
		loc = ClockOffset(m[1], m[2])
	} else {
		loc = ClockZone(zone, DeviceLocation(loc))
	}
	return ClockTime("2006-01-02 15:04:05", base, loc)
}
