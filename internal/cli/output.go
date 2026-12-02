package cli

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/report"
	"github.com/gatework/netops/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/query"
)

// outFlags are the output options every listing command takes.
type outFlags struct {
	format string
	sort   string
	desc   bool
	limit  int
}

func (o *outFlags) add(cmd *cobra.Command, limit int) {
	cmd.Flags().StringVar(&o.format, "format", "table", flagFormat)
	cmd.Flags().StringVar(&o.sort, "sort", "", flagSort)
	cmd.Flags().BoolVar(&o.desc, "desc-order", false, flagDescOrder)
	cmd.Flags().IntVar(&o.limit, "limit", limit, flagLimit)
}

var errFormat = errors.New("cli: unknown format")

func (a *app) outputFormat(format string) string {
	if a.json {
		return "json"
	}
	return format
}

// emit renders t in the chosen format. data is what JSON prints (rows of
// the model, English enums); notes follow a table.
func (a *app) emit(o *outFlags, title string, t *report.Table, data any, notes ...string) error {
	format := a.outputFormat(o.format)
	if o.sort != "" {
		if err := sortTable(t, o.sort, o.desc); err != nil {
			return err
		}
	}
	shown := t
	if o.limit > 0 && len(t.Rows) > o.limit && format != "json" {
		shown = &report.Table{Columns: t.Columns, Rows: t.Rows[:o.limit]}
	}
	switch format {
	case "json":
		return a.invocation.WriteResult(data, a.evidence)
	case "csv":
		return report.CSV(a.out(), shown)
	case "markdown", "md":
		doc := report.Document{Title: title, Sections: []report.Section{{Title: title, Table: shown, Text: notes}}}
		return report.Markdown(a.out(), doc)
	case "table", "text", "":
		if len(t.Rows) == 0 {
			fmt.Fprintln(a.out(), "没有符合条件的"+title)
			for _, n := range notes {
				fmt.Fprintln(a.out(), n)
			}
			return nil
		}
		tt := term.NewTable(t.Columns...)
		for _, r := range shown.Rows {
			tt.Add(r...)
		}
		if _, err := tt.Render(a.out(), 0); err != nil {
			return err
		}
		if len(shown.Rows) < len(t.Rows) {
			fmt.Fprintf(a.out(), "……另有 %d 行未显示（--limit 0 显示全部）\n", len(t.Rows)-len(shown.Rows))
		}
		for _, n := range notes {
			fmt.Fprintln(a.out(), n)
		}
		return nil
	}
	return fmt.Errorf("%w: %s（可选 table、json、csv、markdown）", errFormat, format)
}

// sortTable orders rows by the named column, numerically when the cells
// are numbers ("12.5%", "3 天前" sort by their leading number).
func sortTable(t *report.Table, column string, desc bool) error {
	col := slices.Index(t.Columns, column)
	if col < 0 {
		return invalid("没有名为 %q 的列（可选：%s）", column, strings.Join(t.Columns, "、"))
	}
	num := func(s string) (float64, bool) {
		end := 0
		for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == '.' || s[end] == '-' && end == 0) {
			end++
		}
		v, err := strconv.ParseFloat(s[:end], 64)
		return v, err == nil
	}
	slices.SortStableFunc(t.Rows, func(x, y []string) int {
		a, b := cell(x, col), cell(y, col)
		r := cmp.Compare(a, b)
		if na, ok := num(a); ok {
			if nb, ok := num(b); ok {
				r = cmp.Compare(na, nb)
			}
		}
		if desc {
			return -r
		}
		return r
	})
	return nil
}

func cell(row []string, i int) string {
	if i < len(row) {
		return row[i]
	}
	return ""
}

// session is one command's view of the ledger: the batch, the selected
// devices and the query context.
type session struct {
	v    *workflow.View
	r    *bootstrap.Resources
	clk  clock
	devs []*swtele.Device
	q    query.Context
	// selected is true when selectors narrowed the fleet.
	selected bool
	origin   string
}

func deviceSelection(cmd *cobra.Command, args []string) (device.Selector, error) {
	if len(args) > 0 && cmd.Flags().Changed("select") {
		return device.Selector{}, invalid("请使用 --select 或位置设备选择器中的一种")
	}
	for _, arg := range args {
		if err := cmd.Flags().Set("select", arg); err != nil {
			return device.Selector{}, err
		}
	}
	sel, err := ncli.DeviceSelector(cmd)
	return sel.WithPlatformKey(swtele.PlatformKey), err
}

// session opens the batch and selects devices with the netops selector
// expressions of args (all devices without one).
func (a *app) session(cmd *cobra.Command, args []string, withPrev bool) (*session, error) {
	sel, err := deviceSelection(cmd, args)
	if err != nil {
		return nil, err
	}
	sp := a.refresh[cmd]
	load := a.load
	if sp != nil && sp.on {
		load = a.online
	}
	r, err := load(cmd.Context())
	if err != nil {
		return nil, err
	}
	var v *workflow.View
	origin := "已保存台账"
	switch {
	case sp != nil && sp.on:
		if !a.quiet && !a.json {
			fmt.Fprintln(cmd.ErrOrStderr(), "正在读取设备清单与最近台账…")
		}
		v, err = r.App.CollectionBase(cmd.Context(), withPrev)
		origin = "采集请求"
	case a.snapshot != "":
		var source workflow.Source
		source, err = bootstrap.Source(a.snapshot)
		if err == nil {
			v, err = r.App.ReadSnapshot(cmd.Context(), source, sel)
		}
		origin = "快照文件"
	default:
		v, err = r.App.Open(cmd.Context(), a.batch, withPrev)
	}
	if err != nil {
		return nil, friendly(err)
	}
	s := &session{r: r, v: v, clk: clock{loc: r.Location}, selected: !sel.Empty(), origin: origin}
	if sp != nil && sp.on {
		v, err = a.acquire(cmd, s, sp, sel)
		if err != nil {
			return nil, err
		}
		s.devs = v.Ledger.Devices()
	} else {
		s.devs = v.Ledger.Select(sel)
		if err := a.storedEvidence(cmd, s, sp, sel); err != nil {
			return nil, err
		}
		if s.selected && (cmd.Name() == "locate" || cmd.Name() == "path" || cmd.Flags().Changed("exclude")) {
			v = v.ForDevices(s.devs, nil)
		}
	}
	s.v, s.q = v, query.Context{Ledger: v.Ledger, Graph: v.Graph, Prev: v.Prev}
	return s, nil
}

func (s *session) unavailable(sel device.Selector) []string {
	var unavailable []string
	for _, host := range s.v.Manifest.Failed {
		h, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		id := device.Device{Mgmt: h}
		if s.r.App.Inventory != nil {
			if named, ok := s.r.App.Inventory.ByAddr(h); ok {
				id = named
			}
		}
		if d := s.v.Ledger.AddressOwner(h); d.Matches(sel, id) {
			unavailable = append(unavailable, host)
		}
	}
	return unavailable
}

func (a *app) storedEvidence(cmd *cobra.Command, s *session, sp *refreshSpec, sel device.Selector) error {
	var receipts []cache.Receipt
	var uncovered int
	var dims []evidence.Dimension
	if sp != nil {
		dims = sp.dims
	}
	for _, d := range s.devs {
		rc := workflow.StoredReceipt(d, cache.SourceStored, s.r.App.QueryDimensions(d, dims))
		for _, dimension := range rc.Dimensions {
			if dimension.Status == evidence.StatusPartial || dimension.Status == evidence.StatusFailed || dimension.Status == evidence.StatusNotRequested {
				uncovered++
				break
			}
		}
		receipts = append(receipts, rc)
	}
	if uncovered > 0 {
		a.incomplete = true
		if !a.quiet && !a.json {
			fmt.Fprintf(cmd.ErrOrStderr(), "%d 台设备的所需维度缺少完整观测\n", uncovered)
		}
	}
	unavailable := s.unavailable(sel)
	if len(unavailable) > 0 {
		a.incomplete = true
		if !a.quiet && !a.json {
			fmt.Fprintf(cmd.ErrOrStderr(), "最近批次有 %d 台设备采集失败，可用观测时间见结果\n", len(unavailable))
		}
	}
	a.evidence = struct {
		Batch    string          `json:"batch"`
		Source   string          `json:"source"`
		Failed   []string        `json:"failed,omitempty"`
		Receipts []cache.Receipt `json:"receipts"`
	}{s.v.Manifest.Batch, s.v.Manifest.Source, unavailable, receipts}
	if len(s.devs) == 0 && len(unavailable) == 0 {
		return fmt.Errorf("台账中没有设备匹配：%s", sel.String())
	}
	return nil
}

// dataNote tells which batch and observation time a result comes from.
func (s *session) dataNote() string {
	if len(s.devs) == 0 {
		return "没有可用于本次分析的设备观测"
	}
	first, last := time.Time{}, time.Time{}
	for _, d := range s.devs {
		if first.IsZero() || d.Observed.Before(first) {
			first = d.Observed
		}
		if d.Observed.After(last) {
			last = d.Observed
		}
	}
	at := s.clk.time(first)
	if last.Sub(first) > time.Minute {
		at += " ～ " + s.clk.time(last)
	}
	batch := s.v.Ledger.Batch
	if batch == "" {
		batch = "尚未保存"
	}
	return fmt.Sprintf("数据：%s，批次 %s，采集于 %s（%s）", s.origin, batch, at, s.clk.zone())
}

// matched is the "匹配 N / 共 M" footer.
func matched(n, total int, what string) string {
	return fmt.Sprintf("匹配 %d / 共 %d %s", n, total, what)
}

// parseAge parses "30d", "12h", "90m".
func parseAge(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil {
			return 0, invalid("无效的时长 %q（例如 30d、12h）", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0, invalid("无效的时长 %q（例如 30d、12h）", s)
	}
	return v, nil
}

// parseSpeed parses "1G", "10G", "100M".
func parseSpeed(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	mult := map[byte]float64{'K': 1e3, 'M': 1e6, 'G': 1e9, 'T': 1e12}
	u := strings.ToUpper(strings.TrimSuffix(strings.ToUpper(s), "B"))
	m, ok := mult[u[len(u)-1]]
	if !ok {
		return 0, invalid("无效的速率 %q（例如 1G、100M）", s)
	}
	v, err := strconv.ParseFloat(u[:len(u)-1], 64)
	if err != nil {
		return 0, invalid("无效的速率 %q（例如 1G、100M）", s)
	}
	return uint64(v * m), nil
}
