package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/report"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
)

// All counts describe the selection before pagination. Rows are the visible
// representatives. The raw risk and diagnosis views remain independent.
type triageDocument struct {
	DecidedAt     time.Time      `json:"decided_at,omitzero"`
	Pending       []pendingIssue `json:"pending_review,omitempty"`
	Mode          string         `json:"alert_mode"`
	Environment   string         `json:"environment"`
	Batch         string         `json:"batch"`
	Previous      string         `json:"previous_batch,omitempty"`
	Historical    bool           `json:"historical"`
	Devices       int            `json:"devices"`
	Unobserved    int            `json:"unobserved"`
	InterfaceGaps int            `json:"interface_gaps"`
	AggregateGaps int            `json:"aggregate_gaps"`
	Total         int            `json:"total"`
	Silenced      int            `json:"silenced"`
	Grouped       int            `json:"grouped"`
	Inhibited     int            `json:"inhibited"`
	Deferred      int            `json:"deferred"`
	Unverified    int            `json:"unverified"`
	Rows          []triageRow    `json:"issues"`
}

type triageRow struct {
	PendingFresh bool            `json:"pending_fresh,omitempty"`
	FirstSeen    time.Time       `json:"first_seen,omitzero"`
	Occurrences  int             `json:"occurrences,omitempty"`
	Key          string          `json:"key"`
	Device       string          `json:"device"`
	Mgmt         string          `json:"mgmt"`
	Port         string          `json:"port,omitempty"`
	Role         string          `json:"role,omitempty"`
	Rule         string          `json:"rule"`
	Summary      string          `json:"summary"`
	Severity     assess.Severity `json:"severity"`
	Priority     priority.Level  `json:"priority"`
	State        string          `json:"state"`
	Disposition  string          `json:"disposition"`
	Count        int             `json:"count"`
	Parent       string          `json:"parent,omitempty"`
	SilenceID    string          `json:"silence_id,omitempty"`
	ObservedAt   time.Time       `json:"observed_at"`
	Reasons      []string        `json:"reasons,omitempty"`
	Impact       string          `json:"impact,omitempty"`
	Next         string          `json:"next"`
}

func (t *triageOptions) matches(x alert.Issue) bool {
	id := assess.RuleID(x.Rule)
	return t.ruleMatches(id) &&
		(t.port == "" || t.port == swtele.InterfaceKey(x.Port)) && (t.level == "" || t.level == x.Priority)
}

func (t *triageOptions) include(a *app, o *outFlags, doc *triageDocument, r alert.Record, rank priority.Result, state string) {
	if !t.matches(r.Issue) {
		return
	}
	if state == unverified {
		doc.Unverified++
	}
	if t.newOnly && state != alert.New {
		return
	}
	if t.threshold != assess.SeverityUnset && r.Severity >= t.threshold {
		a.thresholdHit = true
	}
	if r.Severity < t.floor {
		return
	}
	doc.Total++
	if !t.visible(doc, r) {
		return
	}
	args := []string{"diag", "--device", r.Mgmt}
	if r.Port != "" {
		args = append(args, "--port", r.Port)
	}
	row := triageRow{PendingFresh: r.PendingFresh, FirstSeen: r.FirstSeen, Occurrences: r.Occurrences, Key: r.Key, Device: r.Device, Mgmt: r.Mgmt, Role: r.Role, Port: r.Port, Rule: r.Rule, Summary: r.Summary,
		Severity: r.Severity, Priority: r.Priority, State: state, Disposition: r.Disposition, Count: r.Count,
		Parent: r.Parent, SilenceID: r.SilenceID, ObservedAt: r.ObservedAt,
		Next: a.diagnosticCommand(o.command, doc.Batch, args...)}
	if t.explain || t.detail {
		row.Reasons = rank.Reasons
		row.Impact = rank.Impact
	}
	doc.Rows = append(doc.Rows, row)
}

func (t *triageOptions) visible(doc *triageDocument, r alert.Record) bool {
	// An explicit filter may select a child without its parent. Don't hide it.
	expanded := t.decisions || t.detail || t.all || t.muted || t.level != "" || t.port != "" || len(t.rules)+len(t.exclude) > 0 ||
		t.category != "" || t.newOnly || t.resolved || t.floor != assess.SeverityUnset
	if r.Disposition == alert.Silenced || t.decisions && r.SilenceID != "" {
		doc.Silenced++
		return t.all || t.muted || t.detail || t.decisions
	}
	if t.muted {
		return false
	}
	switch r.Disposition {
	case alert.Grouped:
		doc.Grouped++
	case alert.Inhibited:
		doc.Inhibited++
	default:
		if r.Priority <= priority.P2 {
			return true
		}
		doc.Deferred++
	}
	return expanded
}

var transitionText = map[string]string{alert.New: "新增", alert.Ongoing: "持续", alert.Escalated: "升级", alert.Resolved: "恢复", unverified: "待验证"}
var decisionText = map[string]string{alert.Notify: "提醒", alert.Digest: "摘要", alert.Grouped: "合并", alert.Inhibited: "关联", alert.Repeat: "去重", alert.Silenced: "静默", alert.Recorded: "留档"}

func (t *triageOptions) render(a *app, s *session, o *outFlags, doc *triageDocument) error {
	table := &report.Table{Columns: []string{"优先级", "级别", "状态", "设备", "接口", "问题", "数量", "处置"}}
	for _, r := range doc.Rows {
		table.Add(string(r.Priority), severityText[r.Severity], transitionText[r.State], r.Mgmt, r.Port, r.Summary, strconv.Itoa(r.Count), decisionText[r.Disposition])
	}
	format := a.outputFormat(o.format)
	if format == "csv" || format == "markdown" || format == "md" {
		return a.emit(o, "值班风险", table, nil, doc.note(), s.dataNote())
	}
	total := len(doc.Rows)
	if format != "json" && !o.command.Flags().Changed("limit") {
		o.limit = 10
	}
	rows, err := selectedRows(o, table, doc.Rows)
	if err != nil {
		return err
	}
	if format == "json" {
		doc.Rows = rows
		return a.writePage(o, total, doc)
	}
	// selectedRows intentionally leaves implicit machine limits unbounded.
	if o.limit > 0 && len(rows) > o.limit {
		rows = rows[:o.limit]
	}
	fmt.Fprintln(a.out(), doc.note())
	if doc.Mode != "active" && !doc.Historical {
		fmt.Fprintln(a.out(), "按优先级预览处置。当前巡检使用兼容通知。")
	}
	if len(rows) == 0 && len(doc.Pending) == 0 {
		fmt.Fprintln(a.out(), "本页没有匹配的问题。未观测或待验证不能判定为正常。")
	}
	a.printDutyPage(rows, doc.Pending, t.detail)
	if total > o.offset+len(rows) {
		fmt.Fprintf(a.out(), "另有 %d 组，--offset %d 继续\n", total-o.offset-len(rows), o.offset+len(rows))
	}
	if doc.Historical && !t.decisions {
		fmt.Fprintln(a.out(), "历史批次采用当前优先级策略，不套用今天的静默。")
	}
	fmt.Fprintln(a.out(), term.SingleLine(s.dataNote()))
	return nil
}

func (d *triageDocument) note() string {
	var prefix string
	if !d.DecidedAt.IsZero() {
		mode := "正式决策"
		if d.Mode == "passive" {
			mode = "影子决策（兼容通知）"
		}
		prefix = fmt.Sprintf("%s　%s　投递结果需另行核实\n", mode, d.DecidedAt.Format(time.RFC3339))
	}
	return prefix + fmt.Sprintf("%d 台设备，未观测 %d，接口证据不足 %d，聚合证据不足 %d\n匹配 %d 项，合并 %d，关联 %d，低优先级 %d，静默 %d，变化待验证 %d（--detail 展开）",
		d.Devices, d.Unobserved, d.InterfaceGaps, d.AggregateGaps, d.Total, d.Grouped, d.Inhibited, d.Deferred, d.Silenced, d.Unverified)
}

// Keep confirmed emergencies above pending checks, even when a failed
// collection left many devices without usable recovery evidence.
func (a *app) printDutyPage(rows []triageRow, pending []pendingIssue, detail bool) {
	for _, r := range rows {
		if len(pending) > 0 && r.Priority > pending[0].Priority {
			a.printPending(pending, detail)
			pending = nil
		}
		a.printTriageRow(r, detail)
	}
	a.printPending(pending, detail)
}

func (a *app) printTriageRow(r triageRow, detail bool) {
	target := strings.TrimSpace(r.Mgmt + " " + r.Port)
	if r.Role != "" {
		target += " (" + r.Role + ")"
	}
	suffix := ""
	if r.Count > 1 {
		suffix = fmt.Sprintf("，共 %d 项", r.Count)
	}
	fmt.Fprintf(a.out(), "%s %s %s  %s（%s，%s%s）\n", r.Priority, transitionText[r.State], term.SingleLine(target),
		term.SingleLine(r.Summary), severityText[r.Severity], decisionText[r.Disposition], suffix)
	if r.PendingFresh && r.Disposition == alert.Repeat {
		fmt.Fprintln(a.out(), "  静默窗口内的旧观测不补发，等待下一次有效观测")
	}
	if len(r.Reasons) > 0 {
		fmt.Fprintln(a.out(), "  依据", term.SingleLine(strings.Join(r.Reasons, "、")+"。"+r.Impact))
	}
	if detail {
		fmt.Fprintln(a.out(), "  规则", term.SingleLine(r.Rule), "观测", r.ObservedAt.Format(time.RFC3339), "累计", r.Occurrences, "次")
		fmt.Fprintln(a.out(), "  问题", r.Key)
		if r.SilenceID != "" {
			fmt.Fprintln(a.out(), "  静默", term.SingleLine(r.SilenceID))
		}
	}
	fmt.Fprintln(a.out(), "  →", r.Next)
}

// A partial collection must not hide a previously confirmed P0/P1. Keep
// these distinct from findings and from the technical exit threshold.
type pendingIssue struct {
	SilenceID string         `json:"silence_id,omitempty"`
	Key       string         `json:"key"`
	Priority  priority.Level `json:"priority"`
	Mgmt      string         `json:"mgmt"`
	Port      string         `json:"port,omitempty"`
	Rule      string         `json:"rule"`
	LastSeen  time.Time      `json:"last_seen"`
}

func (t *triageOptions) pendingReview(s *session, review *workflow.Review, p decisionPreview, doc *triageDocument) {
	if doc.Historical || t.newOnly || t.resolved || len(p.snapshot.Active) == 0 {
		return
	}
	for _, r := range review.PendingReview(s.devs, p.snapshot, p.now) {
		if r.Severity < t.floor || !t.matches(r.Issue) {
			continue
		}
		silence := r.SilenceID
		if silence == "" && t.muted || silence != "" && !t.muted && !t.all && !t.detail {
			continue
		}
		doc.Pending = append(doc.Pending, pendingIssue{SilenceID: silence, Key: r.Key, Priority: r.Priority, Mgmt: r.Mgmt, Port: r.Port, Rule: r.Rule, LastSeen: r.LastSeen})
	}
	slices.SortFunc(doc.Pending, func(x, y pendingIssue) int {
		return cmp.Or(cmp.Compare(x.Priority, y.Priority), cmp.Compare(x.Key, y.Key))
	})
}

func (a *app) printPending(rows []pendingIssue, detail bool) {
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(a.out(), "另有 %d 项高优先级问题缺少恢复证据，待复核\n", len(rows))
	if !detail && len(rows) > 3 {
		fmt.Fprintf(a.out(), "  仅列前 3 项，--detail 查看其余 %d 项\n", len(rows)-3)
		rows = rows[:3]
	}
	for _, p := range rows {
		fmt.Fprintln(a.out(), "  ", p.Priority, p.Mgmt, term.SingleLine(p.Port), term.SingleLine(p.Rule), "上次观测", p.LastSeen.Format(time.RFC3339))
		if p.SilenceID != "" {
			fmt.Fprintln(a.out(), "    静默", term.SingleLine(p.SilenceID))
		}
		if detail {
			fmt.Fprintln(a.out(), "    问题", term.SingleLine(p.Key))
		}
	}
}
