package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/topology"
)

// Do not interpret a skipped rule as a clean result. A narrow acquisition
// need not cover unrelated disabled, unsupported or unrequested checks.
func (s *patrolSide) coverage(p *patrol.Report, clock func(d *swtele.Device, c evidence.Coverage, id assess.RuleID) string) map[string]int {
	totals := make(map[string]int)
	for _, row := range s.devices {
		d := row.assessment.Device
		covered := check.Coverage(s.round.Coverage(d))
		for _, r := range row.assessment.Assessment.Rules {
			key := patrolRuleCoverage(r, covered)
			if r.State == assess.RuleRan {
				if clock != nil {
					if gap := clock(d, covered, r.Rule); gap != "" {
						totals[gap]++
						continue
					}
				}
				if counterRule(r.Rule) && !s.counterInterval(d) {
					key = "missing_baseline"
				}
			}
			totals[key]++
		}
	}
	for _, g := range []struct{ key, code string }{{"failed", "assessment_failed"}, {"incomplete", "incomplete_assessment"}, {"missing_baseline", "missing_baseline"}} {
		if totals[g.key] > 0 {
			p.Gaps = append(p.Gaps, g.code)
		}
	}
	for _, code := range []string{"future_evidence", "missing_proof", "incomplete_assessment", "stale_evidence"} {
		if totals[code] > 0 {
			p.Gaps = append(p.Gaps, code)
		}
	}
	if len(s.devices) > 0 && totals["passed"]+totals["findings"] == 0 {
		p.Gaps = append(p.Gaps, "no_observations")
	}
	return totals
}

func patrolRuleCoverage(r assess.RuleOutcome, c evidence.Coverage) string {
	switch r.State {
	case assess.RuleFailed:
		return "failed"
	case assess.RuleDisabled:
		return "disabled"
	case assess.RuleRan:
		if r.Findings > 0 {
			return "findings"
		}
		return "passed"
	case assess.RuleSkipped:
		if r.Reason != assess.ReasonInsufficientEvidence || len(r.Missing) == 0 {
			return "incomplete"
		}
		status := "not_requested"
		for _, dim := range r.Missing {
			dims := []evidence.Dimension{dim}
			if dim == check.DimRoutingPeers {
				dims = []evidence.Dimension{swtele.DimBGP, swtele.DimOSPF}
			}
			for _, d := range dims {
				switch c.Status(d) {
				case evidence.StatusUnsupported:
					status = "unsupported"
				case evidence.StatusNotRequested:
				case evidence.StatusUnset, evidence.StatusComplete, evidence.StatusPartial, evidence.StatusFailed:
					return "incomplete"
				}
			}
		}
		return status
	}
	return "incomplete"
}

func counterRule(id assess.RuleID) bool {
	return id == "counters.error_growth" || id == "counters.discard_growth" || id == "flap.resets"
}

// A carried-forward counter can still have a valid timestamp. Require
// the actual predecessor receipt before using it for either transition.
func (s *patrolSide) counterInterval(d *swtele.Device) bool {
	t := s.devices[d.Identity.Mgmt.String()].assessment
	return t.Target != nil && t.Elapsed() > 0 && s.previousRound.Status(t.Prev, swtele.DimCounters).Complete() && s.round.Status(t.Device, swtele.DimCounters).Complete()
}

func projectGrowth(item *patrol.Item, p *patrol.Report, a, b patrolSide, host string, old, f assess.Finding) {
	target := b.devices[host].assessment
	current := target.Growth(f)
	if !b.counterInterval(target.Device) {
		current = check.ErrorGrowth{}
	}
	if len(current.Counters) > 0 {
		var prior []string
		if old.Rule == f.Rule && p.Comparable && b.previous == a.batch && a.previous != "" && a.counterInterval(a.devices[host].assessment.Device) {
			prior = a.devices[host].assessment.Growth(old).Counters
		}
		var continued, single []string
		for _, name := range current.Counters {
			if slices.Contains(prior, name) {
				continued = append(continued, name)
			} else {
				single = append(single, name)
			}
		}
		var groups []string
		if len(continued) > 0 {
			groups = append(groups, "持续增长 · "+strings.Join(continued, "、"))
			item.Evidence = append(item.Evidence, a.previous)
		}
		if len(single) > 0 {
			groups = append(groups, "单次增长 · "+strings.Join(single, "、"))
		}
		item.Summary = "端口错包" + strings.Join(groups, "，")
	} else {
		item.Summary = "端口错包增长，原始区间待核"
		item.Gaps = append(item.Gaps, "missing_sample")
	}
	if current.MissingRatio {
		item.Summary += " · 比率待核"
		p.Gaps = append(p.Gaps, "counter_ratio_unavailable")
	}
	if current.Reset {
		item.Summary += " · 计数器重置"
		item.Gaps = append(item.Gaps, "counter_reset")
	}
	p.Gaps = append(p.Gaps, item.Gaps...)
}

type portReference struct{ device, port string }

// correlatePorts groups evidence by normalized interface, not display
// text. Findings remain individually addressable for drill-down.
func correlatePorts(p *patrol.Report, b patrolSide, keys []findingID) {
	groups := map[portReference][]int{}
	for n, key := range keys {
		f, ok := b.findings[key]
		if !ok || p.Items[n].Status != "fail" || len(p.Items[n].Gaps) != 0 {
			continue
		}
		for _, part := range f.Subject.Parts() {
			if part.Kind != "interface" {
				continue
			}
			ref := portReference{findingField(f, "mgmt"), swtele.InterfaceKey(part.Key)}
			groups[ref] = append(groups[ref], n)
			break
		}
	}
	p.Coverage["affected_ports"] = len(groups)
	for ref, ids := range groups {
		d := b.devices[ref.device].assessment
		var tags []string
		if d.Graph != nil && b.round.Status(d.Device, swtele.DimNeighbors).Complete() && d.Graph.Role(d.Device, ref.port) == topology.RoleInfra {
			tags = append(tags, "互联端口")
		}
		if len(ids) > 1 {
			causes := []string{}
			for _, id := range ids {
				group, _, _ := strings.Cut(p.Items[id].Rule, ".")
				label := cmp.Or(map[string]string{"optics": "光模块", "counters": "计数器", "capacity": "速率", "link": "链路", "flap": "抖动"}[group], group)
				if !slices.Contains(causes, label) {
					causes = append(causes, label)
				}
			}
			tags = append(tags, fmt.Sprintf("同端口 %d 项（%s）", len(ids), strings.Join(causes, "、")))
		}
		if len(tags) > 0 {
			for _, id := range ids {
				p.Items[id].Summary += " · " + strings.Join(tags, " · ")
			}
		}
	}
}

// For a routing rule the catalog uses a synthetic dimension. A clean
// outcome covers every complete protocol, while an individual peer
// finding uses only its own protocol in patrolClock.
func ruleClock(q patrol.Query, d *swtele.Device, c evidence.Coverage, dims []evidence.Dimension, runtime time.Duration) string {
	gap := ""
	for _, dim := range dims {
		if !c.Complete(dim) {
			return "incomplete_assessment"
		}
		actual := []evidence.Dimension{dim}
		if dim == check.DimRoutingPeers {
			actual = []evidence.Dimension{swtele.DimBGP, swtele.DimOSPF}
		}
		for _, sample := range actual {
			if !c.Complete(sample) {
				continue
			}
			reason := patrolAge(q.Now, d.CollectedAt(sample), patrolTTL(q.Profile, sample, runtime))
			if reason != "" {
				if reason != "stale_evidence" {
					return reason
				}
				gap = reason
			}
		}
	}
	return gap
}
