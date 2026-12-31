package cli

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// Patrol never refreshes a ledger or writes an archive. An environment-level
// assessment can involve both ends of a link and must not be filtered after evaluation.
func Patrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	if operator.DeviceAuthorization(ctx) != nil {
		return patrol.Report{}, operator.ErrDenied
	}
	// The implicit standalone profile does not require environments/default.yml.
	name := q.Environment
	if name == "default" && !q.Layout.Managed() && q.Profile == nil {
		_, err := q.Layout.ReadEnvironment(ctx, name, "")
		if errors.Is(err, fs.ErrNotExist) {
			name = ""
		} else if err != nil {
			return patrol.Report{}, err
		}
	}
	r, err := bootstrap.LoadSettings(ctx, q.Layout, bootstrap.Settings{Environment: name, BoundEnvironment: true, Query: true, Offline: true, Pinned: true, ReadOnly: true, ExistingInventory: true, NativeOnly: true})
	if err != nil {
		return patrol.Report{}, err
	}
	before, after, err := r.Archive().Patrol(ctx, q.Before, q.After)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ledger.ErrNoBatch) {
		return patrol.Report{Gaps: []string{"ledger_unavailable"}}, nil
	}
	if err != nil {
		return patrol.Report{}, err
	}
	// A single scheduler receipt can support a current observation even
	// when there is no predecessor. Bind each supplied side independently.
	if (q.Scheduled || q.AfterRound.Job != "") && !matchesReceipt(after, q.AfterRound) ||
		(q.Scheduled || q.BeforeRound.Job != "") && !matchesReceipt(before, q.BeforeRound) {
		return patrol.Report{Gaps: []string{"ledger_receipt_mismatch"}}, nil
	}
	return patrolReport(ctx, q, before, after)
}

func matchesReceipt(r bootstrap.PatrolRound, round patrol.Round) bool {
	return r.View != nil && r.ID == round.Ledger && round.Collection != "" && r.View.Manifest.CollectionID == round.Collection
}

type patrolSide struct {
	assessmentSide
	policy        string
	previous      string
	previousRound ledger.Round
	findings      map[findingID]assess.Finding
	gaps          []string
}

func frozenSide(r bootstrap.PatrolRound) patrolSide {
	s := patrolSide{findings: map[findingID]assess.Finding{}}
	if r.View == nil {
		s.gaps = append(s.gaps, "ledger_unavailable")
		return s
	}
	v := r.View
	if base := v.ComparisonBase(); base != nil {
		s.previous = base.Ledger.Batch
		s.previousRound = base.Manifest.Round()
	}
	if len(r.Risks) == 0 {
		s.gaps = append(s.gaps, "assessment_unavailable")
	}
	bind := v.AssessmentBinder(nil)
	var results []workflow.DeviceAssessment
	for _, row := range r.Risks {
		if row.Scope != "observed" {
			s.gaps = append(s.gaps, "partial_ledger")
			continue
		}
		addr, err := netip.ParseAddr(row.Mgmt)
		d := v.Ledger.ByMgmt(addr)
		if err != nil || d == nil || row.DeviceID != "" && row.DeviceID != d.Identity.Normalize().ID {
			s.gaps = append(s.gaps, "identity_unverified")
			continue
		}
		if row.PolicySource != "publication" || row.Policy == "" {
			s.gaps = append(s.gaps, "policy_unverified")
		}
		if len(results) == 0 {
			s.policy = row.Policy
		}
		if s.policy != row.Policy || row.PolicySource != "publication" {
			s.policy = ""
		}
		s.validate(row.Mgmt, &row.Assessment)
		result := bind(d)
		result.Assessment = row.Assessment
		results = append(results, result)
	}
	s.assessmentSide = assessmentOf(v, results)
	if len(results) != len(v.Manifest.Devices) {
		s.gaps = append(s.gaps, "partial_ledger")
	}
	return s
}

func (s *patrolSide) validate(host string, result *assess.Assessment) {
	valid := make([]assess.Finding, 0, len(result.Findings))
	for _, f := range result.Findings {
		if len(f.Subject.Parts()) == 0 || findingField(f, "mgmt") != host {
			s.gaps = append(s.gaps, "invalid_finding")
			s.policy = ""
			continue
		}
		key := findingKey(f)
		if _, ok := s.findings[key]; ok {
			s.gaps = append(s.gaps, "ambiguous_finding")
			s.policy = ""
			continue
		}
		s.findings[key] = f
		valid = append(valid, f)
	}
	result.Findings = valid
}

func patrolReport(ctx context.Context, q patrol.Query, before, after bootstrap.PatrolRound) (patrol.Report, error) {
	return comparePatrol(ctx, q, before, after, frozenSide(before), frozenSide(after), nil)
}

func comparePatrol(ctx context.Context, q patrol.Query, before, after bootstrap.PatrolRound, a, b patrolSide, changes map[findingID]string) (patrol.Report, error) {
	p := patrol.Report{Before: before.ID, After: after.ID, Source: "swtele_ledger", ObservedAt: after.At.UTC()}
	if after.ID == "" {
		p.Gaps = append(p.Gaps, "ledger_unavailable")
		return p, nil
	}
	p.Gaps = append(p.Gaps, b.gaps...)
	p.Checked = len(b.devices)
	if p.Checked == 0 {
		return p, nil
	}
	comparePatrolScope(&p, q, before, after, a, b)
	catalog, err := check.Catalog()
	if err != nil {
		return patrol.Report{}, err
	}
	metas := map[assess.RuleID]assess.Meta{}
	for _, m := range catalog.Metas() {
		metas[m.ID] = m
	}
	ttl := nboot.DefaultRuntimeTTL
	if q.Profile != nil {
		ttl = cmp.Or(q.Profile.RuntimeTTL, ttl)
	}
	// The baseline is historical. Only the current side must satisfy
	// the freshness policy, and only for dimensions the rule used.
	p.Coverage = b.coverage(&p, func(d *swtele.Device, c evidence.Coverage, id assess.RuleID) string {
		m, ok := metas[id]
		if !ok || len(m.Requires) == 0 {
			return patrolAge(q.Now, after.At, ttl)
		}
		return ruleClock(q, d, c, m.Requires, ttl)
	})
	if q.Before != "" {
		a.coverage(&p, nil)
	}
	if p.Coverage["passed"]+p.Coverage["findings"] == 0 {
		p.Comparable = false
	}
	if after.At.After(q.Now) || after.At.IsZero() {
		p.Comparable = false
		p.Gaps = append(p.Gaps, "invalid_evidence_time")
	}
	all, keys := patrolFindings(a, b)
	for _, key := range keys {
		f := all[key]
		if err := ctx.Err(); err != nil {
			return patrol.Report{}, err
		}
		item := projectRisk(&p, q, a, b, key, f, metas[f.Rule], ttl)
		if changes != nil {
			changes[key] = item.Change
		}
		switch item.Status {
		case "pass":
			item.Summary = "本轮复核通过，上轮发现" + item.Summary
		case "unknown":
			item.Summary = "证据不足，需复核" + item.Summary
		}
		p.Items = append(p.Items, item)
	}
	if q.Review {
		correlatePorts(&p, b, keys)
	}
	return p, nil
}

func comparePatrolScope(p *patrol.Report, q patrol.Query, before, after bootstrap.PatrolRound, a, b patrolSide) {
	if q.Before != "" {
		p.Gaps = append(p.Gaps, a.gaps...)
		switch {
		case before.ID == "" || after.ID <= before.ID || !after.At.After(before.At):
			p.Gaps = append(p.Gaps, "not_newer")
		case a.policy == "" || a.policy != b.policy:
			p.Gaps = append(p.Gaps, "policy_changed")
		case !maps.EqualFunc(a.devices, b.devices, func(x, y deviceRules) bool { return x.assessment.Device.SameObservation(y.assessment.Device.Identity) }):
			p.Gaps = append(p.Gaps, "scope_changed")
		default:
			p.Comparable = true
		}
	}
}

// The first published sample can establish an interface state but cannot
// establish the earlier counter interval. Keep that gap on trend evidence
// alone when no finding depends on it. The full patrol remains unchanged.
func situationGaps(p patrol.Report, first bool) (gaps, trend []string) {
	if !first || !p.Comparable || p.Coverage["missing_baseline"] > 0 || !slices.Contains(p.Gaps, "missing_baseline") {
		return p.Gaps, nil
	}
	for _, item := range p.Items {
		if counterRule(assess.RuleID(item.Rule)) {
			return p.Gaps, nil
		}
	}
	for _, gap := range p.Gaps {
		if gap != "missing_baseline" {
			gaps = append(gaps, gap)
		}
	}
	return gaps, []string{"missing_baseline"}
}

func patrolFindings(a, b patrolSide) (map[findingID]assess.Finding, []findingID) {
	all := maps.Clone(b.findings)
	for key, f := range a.findings {
		if _, ok := all[key]; !ok {
			all[key] = f
		}
	}
	// Shared pagination signs the ordered projection. Preserve distinct lanes
	// and peers even when two redacted labels compare equal.
	keys := slices.SortedFunc(maps.Keys(all), func(x, y findingID) int {
		return cmp.Or(cmp.Compare(x.rule, y.rule), cmp.Compare(x.object, y.object))
	})
	return all, keys
}

func patrolSubject(item *patrol.Item, q patrol.Query, src workflow.DeviceAssessment, f assess.Finding) {
	item.Subject = swtele.ObservationKey(src.Device.Identity)
	if !q.Assistant {
		item.Subject = term.SingleLine(cmp.Or(src.Device.Identity.Name, findingField(f, "mgmt")))
	}
	item.Unit = "设备"
	for _, part := range f.Subject.Parts() {
		if part.Kind == "interface" {
			item.Unit = "端口"
			item.Subject += "/" + term.SingleLine(part.Key)
			if lane := findingField(f, "lane"); lane != "" {
				item.Subject += "/lane/" + term.SingleLine(lane)
			}
			if direction := findingField(f, "direction"); direction == "入" || direction == "出" {
				item.Subject += "/" + direction
			}
			break
		}
	}
}

func patrolMetadata(item *patrol.Item, q patrol.Query, src workflow.DeviceAssessment, f assess.Finding, key findingID, m assess.Meta) {
	patrolSubject(item, q, src, f)
	item.Identity = swtele.ObservationKey(src.Device.Identity) + "|" + key.object
	item.Layer = "runtime"
	item.Verify = []string{"核对同一设备和端口的后续观测及对端状态", "复核受影响终端同一时段的业务结果"}
	if m.Category == assess.CategoryConfiguration || slices.Equal(m.Requires, []evidence.Dimension{swtele.DimConfig}) {
		item.Layer = "configuration"
	}
	for _, dim := range m.Requires {
		d := patrolDimension(f, dim)
		item.Dimensions = append(item.Dimensions, string(d))
		if at := src.Device.CollectedAt(d); at.After(item.ObservedAt) {
			item.ObservedAt = at
		}
	}
}

func projectRisk(p *patrol.Report, q patrol.Query, a, b patrolSide, key findingID, f assess.Finding, m assess.Meta, ttl time.Duration) patrol.Item {
	item := patrol.Item{Rule: string(f.Rule), Severity: f.Severity.String(), Summary: cmp.Or(m.Title, "设备生命周期风险"), Change: "incomparable", Status: "unknown", Next: "swtele.risk.history"}
	host := findingField(f, "mgmt")
	src := b.devices[host].assessment
	_, present := b.findings[key]
	old, prior := a.findings[key]
	if !present {
		src = a.devices[host].assessment
	}

	m.Requires = check.ComparisonDimensions(f, m.Requires)
	patrolMetadata(&item, q, src, f, key, m)
	if f.Rule == "counters.error_growth" && present {
		projectGrowth(&item, p, a, b, host, old, f)
	}
	if prior {
		item.Evidence = append(item.Evidence, p.Before)
	}
	if present {
		item.Evidence = append(item.Evidence, p.After)
	}
	reason := patrolClock(q, b, f, m.Requires, ttl)
	if reason == "" && len(m.Requires) == 0 {
		reason = patrolAge(q.Now, p.ObservedAt, ttl)
	}
	if present && !p.ObservedAt.After(q.Now) && !p.ObservedAt.IsZero() {
		projectFailure(&item, reason)
	}
	if reason != "" {
		item.Gaps = append(item.Gaps, reason)
		p.Gaps = append(p.Gaps, reason)
		return item
	}
	if !p.Comparable {
		return item
	}
	switch reason := patrolGap(a, b, src, f, m.Requires); {
	case reason != "":
		if reason == "missing_sample" && f.Rule == "counters.error_growth" && b.devices[host].assessment.Growth(f).Reset {
			reason = "counter_reset"
			item.Summary += " · 计数器重置"
		}
		item.Gaps = append(item.Gaps, reason)
		p.Gaps = append(p.Gaps, reason)
	case !present:
		item.Status, item.Change = "pass", "resolved"
		item.ObservedAt = time.Time{}
		for _, dim := range m.Requires {
			if at := b.devices[host].assessment.Device.CollectedAt(patrolDimension(f, dim)); at.After(item.ObservedAt) {
				item.ObservedAt = at
			}
		}
		item.Evidence = append(item.Evidence, p.After)
	case !prior:
		item.Change = "new"
		item.Evidence = []string{p.Before, p.After}
	case old.Severity < f.Severity:
		item.Change = "worse"
	case old.Severity > f.Severity:
		item.Change = "improved"
	default:
		item.Change = "persistent"
	}
	return item
}

// Expired findings stay visible, but only fresh evidence establishes impact.
func projectFailure(item *patrol.Item, gap string) {
	switch gap {
	case "":
		item.Status, item.Impact = "fail", 1
	case "stale_evidence":
		item.Status, item.Confirmation = "fail", "needs_verification"
	}
}

func patrolGap(a, b patrolSide, src workflow.DeviceAssessment, f assess.Finding, requires []evidence.Dimension) string {
	if len(requires) == 0 {
		return "missing_proof"
	}
	for _, s := range []patrolSide{a, b} {
		if counterRule(f.Rule) && !s.counterInterval(src.Device) {
			return "missing_baseline"
		}
		if reason := s.gap(src, f, requires); reason != "" {
			return reason
		}
	}
	for _, h := range patrolHosts(f) {
		before, after := a.devices[h].assessment, b.devices[h].assessment
		if before.Target == nil || after.Target == nil {
			return "missing_observation"
		}
		for _, dim := range requires {
			if after.Device.SampleInterval(before.Device, patrolDimension(f, dim)) <= 0 {
				return "not_newer"
			}
		}
	}
	return ""
}

func patrolHosts(f assess.Finding) []string {
	hosts := []string{findingField(f, "mgmt")}
	if peer := findingField(f, "peer_mgmt"); peer != "" {
		hosts = append(hosts, peer)
	}
	return hosts
}

func patrolDimension(f assess.Finding, d evidence.Dimension) evidence.Dimension {
	if d == check.DimRoutingPeers {
		parts := f.Subject.Parts()
		return swtele.Peer{Proto: swtele.Protocol(parts[len(parts)-1].Kind)}.Dimension()
	}
	return d
}

func patrolTTL(profile *nboot.Environment, dim evidence.Dimension, runtime time.Duration) time.Duration {
	switch {
	case dim == swtele.DimConfig || dim == swtele.DimConfigBackup:
		if profile != nil {
			return cmp.Or(profile.ConfigTTL, nboot.DefaultConfigTTL)
		}
		return nboot.DefaultConfigTTL
	case slices.Contains(bootstrap.FastDimensions(), dim):
		if profile != nil {
			return profile.FastAge()
		}
		return nboot.DefaultFastTTL
	default:
		return runtime
	}
}

// Validate the entire current observation, including the far end of a link.
// A stale dimension must not mask another dimension sampled in the future.
func patrolClock(q patrol.Query, b patrolSide, f assess.Finding, requires []evidence.Dimension, runtime time.Duration) string {
	gap := ""
	for _, host := range patrolHosts(f) {
		after := b.devices[host].assessment
		if after.Target == nil {
			return "missing_observation"
		}
		for _, dim := range requires {
			dim = patrolDimension(f, dim)
			if !b.round.Status(after.Device, dim).Complete() {
				return "incomplete_assessment"
			}
			if reason := patrolAge(q.Now, after.Device.CollectedAt(dim), patrolTTL(q.Profile, dim, runtime)); reason != "" {
				if reason != "stale_evidence" {
					return reason
				}
				gap = reason
			}
		}
	}
	return gap
}

func patrolAge(now, at time.Time, ttl time.Duration) string {
	switch {
	case at.IsZero():
		return "missing_proof"
	case at.After(now):
		return "future_evidence"
	case now.Sub(at) > ttl:
		return "stale_evidence"
	}
	return ""
}
