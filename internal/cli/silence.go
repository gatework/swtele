package cli

import (
	"context"
	"fmt"
	"os/user"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/priority"
)

type silenceOptions struct {
	request    alert.Silence
	start, end string
	duration   time.Duration
	dry        bool
}

func (a *app) silenceCmd() *cobra.Command {
	var o silenceOptions
	root := &cobra.Command{Use: "silence", Short: "管理有期限的告警静默，保留问题、历史和审计"}
	add := &cobra.Command{Use: "add", Short: "精确指定对象、规则、原因和期限，最长 7 天", Args: cobra.NoArgs,
		Example: "  swtele silence add --device 192.0.2.1 --port GE1/0/1 --rule link.down --for 30m --reason 计划维护 --dry-run",
		RunE:    func(cmd *cobra.Command, _ []string) error { return o.add(cmd, a) }}
	fl := add.Flags()
	fl.StringVar(&o.request.Device, "device", "", "唯一设备名、ID 或管理 IP")
	fl.StringVar(&o.request.Port, "port", "", "指定设备的单个端口（P0 端口必须指定）")
	fl.StringVar(&o.request.Rule, "rule", "", "完整规则 ID，例如 link.down")
	fl.StringVar(&o.request.Key, "key", "", "限定 --triage --detail 中的问题标识")
	fl.StringVar(&o.request.Site, "site", "", "精确站点，条件取交集")
	fl.StringVar(&o.request.Role, "role", "", "精确角色，条件取交集")
	fl.StringVar(&o.request.Reason, "reason", "", "维护原因，仅存入本地审计")
	fl.StringVar(&o.start, "from", "", "开始时间，RFC3339，默认立即")
	fl.StringVar(&o.end, "until", "", "到期时间，RFC3339")
	fl.DurationVar(&o.duration, "for", 0, "持续时长，例如 30m，P0 最长 24h")
	fl.BoolVar(&o.dry, "dry-run", false, "预览当前命中数量和保护范围，不写入")
	add.MarkFlagsMutuallyExclusive("until", "for")
	var reason string
	cancel := &cobra.Command{Use: "cancel <ID>", Short: "提前解除静默，保留历史", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return a.manageSilence(cmd, args[0], reason, true) }}
	cancel.Flags().StringVar(&reason, "reason", "", "解除原因，仅存入本地审计")
	show := &cobra.Command{Use: "show <ID>", Short: "查看时间窗口、状态及命中批次（审计原因脱敏）", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return a.manageSilence(cmd, args[0], "", false) }}
	list := &cobra.Command{Use: "list", Short: "列出静默历史，包括已到期和已取消的记录", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.manageSilence(cmd, "", "", false) }}
	root.AddCommand(add, list, show, cancel)
	return root
}

func (a *app) silenceResources(ctx context.Context) (*bootstrap.Resources, error) {
	if a.batch != "" {
		return nil, invalid("静默属于当前环境，不能指定 --batch")
	}
	return a.openResources(ctx, bootstrap.Settings{Query: true, ReadOnly: true, Pinned: true, ExistingInventory: true})
}

func silenceActor() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("无法取得本地操作人：%w", err)
	}
	return "uid:" + u.Uid, nil
}

func validateSilenceRule(rule string) error {
	if rule == string(priority.LinkDown) || rule == string(priority.AggregateDown) {
		return nil
	}
	for status := range lifecycleText {
		if rule == "lifecycle."+string(status) {
			return nil
		}
	}
	cat, err := check.Catalog()
	if err != nil {
		return err
	}
	if _, ok := cat.Lookup(assess.RuleID(rule)); !ok {
		return invalid("静默需要已知且完整的规则 ID")
	}
	return nil
}

func (o *silenceOptions) validate(cmd *cobra.Command, now time.Time) error {
	s := &o.request
	for _, name := range []string{"device", "port", "rule", "role", "site", "key", "from", "until"} {
		f := cmd.Flags().Lookup(name)
		value := f.Value.String()
		if f.Changed && (strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "*?[]\r\n\t")) {
			return invalid("--%s 需要单个精确值", name)
		}
	}
	if s.Device == "" && (s.Port != "" || s.Key != "") {
		return invalid("--port 和 --key 需要 --device")
	}
	if err := validateSilenceRule(s.Rule); err != nil {
		return err
	}
	actor, err := silenceActor()
	if err != nil {
		return err
	}
	s.CreatedAt, s.Start, s.Actor = now, now, actor
	if o.start != "" {
		s.Start, err = time.Parse(time.RFC3339, o.start)
		if err != nil {
			return invalid("--from 需要 RFC3339 时间")
		}
	}
	s.Start = s.Start.UTC()
	s.End = s.Start.Add(o.duration)
	if o.end != "" {
		s.End, err = time.Parse(time.RFC3339, o.end)
		if err != nil {
			return invalid("--until 需要 RFC3339 时间")
		}
		s.End = s.End.UTC()
	}
	if s.Validate() != nil || !s.End.After(now) {
		return invalid("请指定设备、站点或角色，填写原因，并用 --for 或 --until 指定未来到期且不超过 7 天的窗口")
	}
	return nil
}

func (o *silenceOptions) add(cmd *cobra.Command, a *app) error {
	if err := o.validate(cmd, a.decisionTime()); err != nil {
		return err
	}
	ctx := cmd.Context()
	r, err := a.silenceResources(ctx)
	if err != nil {
		return err
	}
	v, err := r.App.Open(ctx, "", true)
	if err != nil {
		return friendly(err)
	}
	s := &session{v: v, r: r}
	if err := o.bind(s); err != nil {
		return err
	}
	as, err := s.assess(ctx)
	if err != nil {
		return err
	}
	review, err := s.review(as)
	if err != nil {
		return err
	}
	records, err := a.previewIssues(ctx, s, review)
	if err != nil {
		return err
	}
	matches, protected, err := o.preview(records.rows)
	if err != nil {
		return err
	}
	rule := o.request
	if !o.dry {
		rule, err = r.Alerts.Add(ctx, rule)
		if err != nil {
			return err
		}
	}
	item := silenceView(rule, o.request.CreatedAt)
	item.Preview, item.Matches, item.Protected = o.dry, matches, protected
	return a.renderSilences([]silenceEntry{item}, false)
}

func (o *silenceOptions) bind(s *session) error {
	x := &o.request
	q := diagnosticOptions{target: x.Device}
	for _, d := range s.v.Ledger.Devices() {
		id := d.Identity
		if x.Site != "" && x.Site != id.Site || x.Role != "" && x.Role != id.Role {
			continue
		}
		if x.Device == "" || q.names(id, d.Name()) {
			s.devs = append(s.devs, d)
		}
	}
	if len(s.devs) == 0 || x.Device != "" && len(s.devs) != 1 {
		return invalid("静默范围无法确认，请核对台账中的设备、站点和角色")
	}
	if x.Device != "" {
		d := s.devs[0]
		x.Device = d.Identity.Mgmt.String()
		x.Generation = swtele.ObservationKey(d.Identity)
		if x.Port != "" && d.Interfaces.Get(x.Port) == nil && d.Aggregate(x.Port) == nil {
			return invalid("设备台账中没有指定端口")
		}
	}
	return nil
}

func (o *silenceOptions) preview(records []alert.Record) (int, int, error) {
	x := o.request
	at := x.Start
	if at.Before(x.CreatedAt) {
		at = x.CreatedAt
	}
	var matches, protected int
	for _, r := range records {
		if x.Key != "" && x.Key != r.Key || x.Rule != r.Rule || x.Port != "" && swtele.InterfaceKey(x.Port) != swtele.InterfaceKey(r.Port) {
			continue
		}
		if x.Matches(r.Issue, at) {
			matches++
		} else if r.Priority == priority.P0 {
			protected++
		}
	}
	if x.Device != "" && protected > 0 && matches == 0 {
		return 0, 0, invalid("P0 需指定设备、对应端口和精确规则，子对象需 --key，期限不能超过 24 小时")
	}
	if x.Key != "" && matches == 0 {
		return 0, 0, invalid("指定的问题标识与当前对象或规则不匹配")
	}
	return matches, protected, nil
}

func (a *app) manageSilence(cmd *cobra.Command, id, reason string, cancel bool) error {
	if cancel && strings.TrimSpace(reason) == "" {
		return invalid("解除静默必须提供 --reason")
	}
	ctx := cmd.Context()
	r, err := a.silenceResources(ctx)
	if err != nil {
		return err
	}
	snapshot, err := r.Alerts.Snapshot(ctx)
	if err != nil {
		return err
	}
	now := a.decisionTime()
	if cmd.Name() == "list" {
		rows := make([]silenceEntry, 0, len(snapshot.Silences))
		for _, s := range snapshot.Silences {
			rows = append(rows, silenceView(s, now))
		}
		return a.renderSilences(rows, true)
	}
	i := slices.IndexFunc(snapshot.Silences, func(s alert.Silence) bool { return s.ID == id })
	if i < 0 {
		return invalid("没有对应的静默记录")
	}
	s := snapshot.Silences[i]
	if cancel {
		if !s.CanceledAt.IsZero() || !now.Before(s.End) {
			return invalid("静默已解除或已到期")
		}
		actor, err := silenceActor()
		if err != nil {
			return err
		}
		if err := r.Alerts.Cancel(ctx, id, actor, reason, now); err != nil {
			return err
		}
		s.CanceledAt = now
	}
	item := silenceView(s, now)
	item.History, err = r.Alerts.Hits(ctx, id)
	if err != nil {
		return err
	}
	return a.renderSilences([]silenceEntry{item}, false)
}

// Deliberately project an allowlist. In particular no free-text reason,
// account name, device generation or raw evidence is serialized.
type silenceEntry struct {
	ID         string      `json:"id,omitempty"`
	Rule       string      `json:"rule"`
	Device     string      `json:"device,omitempty"`
	Port       string      `json:"port,omitempty"`
	Key        string      `json:"key,omitempty"`
	Role       string      `json:"role,omitempty"`
	Site       string      `json:"site,omitempty"`
	State      string      `json:"state"`
	CreatedAt  time.Time   `json:"created_at"`
	Start      time.Time   `json:"start"`
	End        time.Time   `json:"end"`
	CanceledAt time.Time   `json:"canceled_at,omitzero"`
	Hits       int         `json:"hits"`
	History    []alert.Hit `json:"history,omitempty"`
	Preview    bool        `json:"dry_run,omitempty"`
	Matches    int         `json:"matches"`
	Protected  int         `json:"protected"`
}

func silenceView(s alert.Silence, now time.Time) silenceEntry {
	state := "scheduled"
	switch {
	case !s.CanceledAt.IsZero():
		state = "canceled"
	case !now.Before(s.End):
		state = "expired"
	case s.Active(now):
		state = "active"
	}
	return silenceEntry{ID: s.ID, Rule: s.Rule, Device: s.Device, Port: s.Port, Key: s.Key, Role: s.Role, Site: s.Site,
		State: state, CreatedAt: s.CreatedAt, Start: s.Start, End: s.End, CanceledAt: s.CanceledAt, Hits: s.Hits}
}

func (a *app) renderSilences(rows []silenceEntry, list bool) error {
	if a.json {
		if list {
			return a.writeQuery(rows)
		}
		return a.writeQuery(rows[0])
	}
	if len(rows) == 0 {
		fmt.Fprintln(a.out(), "没有静默记录")
	}
	labels := map[string]string{"preview": "拟静默", "active": "生效中", "canceled": "已解除", "scheduled": "待生效", "expired": "已到期"}
	for _, row := range rows {
		if row.Preview {
			fmt.Fprintln(a.out(), "仅预览，未写入")
			row.State = "preview"
		}
		fmt.Fprintln(a.out(), term.SingleLine(strings.TrimSpace(strings.Join([]string{row.ID, labels[row.State], row.Rule, row.Device, row.Port, row.Site, row.Role}, " "))))
		fmt.Fprintf(a.out(), "  %s 至 %s，累计命中 %d 次\n", row.Start.Format(time.RFC3339), row.End.Format(time.RFC3339), row.Hits)
		if row.Preview || row.Matches+row.Protected > 0 {
			fmt.Fprintf(a.out(), "  当前问题匹配 %d 项，P0 保护 %d 项\n", row.Matches, row.Protected)
		}
		for _, h := range row.History {
			fmt.Fprintln(a.out(), "  ", h.At.Format(time.RFC3339), term.SingleLine(h.Batch), h.Key)
		}
	}
	return nil
}
