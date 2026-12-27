package clidoc

import (
	"math"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/swtele"
)

var ciscoRate = regexp.MustCompile(`^(\d+ (?:minute|second)s?) (input|output) rate (\d+) bits/sec, (\d+) packets/sec$`)

// CiscoRate handles both IOS and NX-OS averaging windows.
func (d *Doc) CiscoRate(line parse.Line, rates *swtele.Rates) bool {
	m := ciscoRate.FindStringSubmatch(strings.TrimSpace(line.Text))
	if m == nil {
		return false
	}
	if !SetRate(rates, m[1], m[2], Float(m[3]), Float(m[4])) {
		d.Degrade(swtele.DimRates, IssueValue, &line)
	}
	return true
}

// SetRate keeps the longest reported averaging window. Changing it drops
// the other direction until a sample with that same window is observed.
func SetRate(r *swtele.Rates, window, direction string, bps, pps swtele.Opt[float64]) bool {
	w := Duration(window)
	valid := func(rate swtele.Opt[float64]) bool { return rate.OK && rate.V >= 0 && !math.IsInf(rate.V, 0) }
	if !w.OK || w.V <= 0 || !valid(bps) || !valid(pps) || direction != "input" && direction != "output" {
		return false
	}
	if w.V < r.Window {
		return true
	}
	if w.V > r.Window {
		*r = swtele.Rates{Window: w.V}
	}
	if direction == "input" {
		r.InBps, r.InPps = bps, pps
	} else {
		r.OutBps, r.OutPps = bps, pps
	}
	return true
}
