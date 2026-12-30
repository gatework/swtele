package cli

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/report"
	"github.com/gatework/netops/v2/report/render"
	"github.com/gatework/netops/v2/term"
)

// outFlags are the output options every listing command takes.
type outFlags struct {
	command *cobra.Command
	format  string
	sort    string
	desc    bool
	limit   int
	offset  int
}

func addFormats(cmd *cobra.Command, target *string, defaultFormat string, formats ...string) {
	cmd.Flags().StringVar(target, "format", defaultFormat, "输出格式："+strings.Join(formats, "、"))
	cmd.Flags().Lookup("format").Annotations = map[string][]string{"formats": formats}
	ncli.SetChoices(cmd.Flags().Lookup("format"), formats...)
}

func validateOutputFormat(cmd *cobra.Command) error {
	if flag := cmd.Flags().Lookup("format"); flag != nil && flag.Changed && len(flag.Annotations["formats"]) > 0 {
		formats := flag.Annotations["formats"]
		value := flag.Value.String()
		if value == "md" {
			value = "markdown"
		}
		if value == "text" && slices.Contains(formats, "table") {
			value = "table"
		}
		if value == "table" && slices.Contains(formats, "text") {
			value = "text"
		}
		if !slices.Contains(formats, value) {
			return invalid("--format %q 无效，可选 %s", flag.Value.String(), strings.Join(formats, "、"))
		}
	}
	return nil
}

func (o *outFlags) add(cmd *cobra.Command, limit int, extra ...string) {
	o.command = cmd
	addFormats(cmd, &o.format, "table", append([]string{"table", "json", "csv", "markdown"}, extra...)...)
	cmd.Flags().StringVar(&o.sort, "sort", "", flagSort)
	cmd.Flags().BoolVar(&o.desc, "desc-order", false, flagDescOrder)
	cmd.Flags().IntVar(&o.limit, "limit", limit, flagLimit)
	// A path and a catalog detail are single documents, not row lists.
	switch cmd.Name() {
	case "path", "access", "show":
	default:
		cmd.Flags().IntVar(&o.offset, "offset", 0, "排序后跳过的行数，从 0 开始")
	}
}

var errFormat = fmt.Errorf("%w: 未知输出格式", ncli.ErrUsage)

func (a *app) outputFormat(format string) string {
	if a.json {
		return "json"
	}
	return format
}

// emitRows preserves the released JSON row type and applies the visible table order.
func emitRows[T any](a *app, o *outFlags, title string, t *report.Table, rows []T, notes ...string) error {
	if a.outputFormat(o.format) != "json" {
		return a.emit(o, title, t, nil, notes...)
	}
	shown, err := selectedRows(o, t, rows)
	if err != nil {
		return err
	}
	return a.writePage(o, len(rows), shown)
}

// emitProjected builds machine records only for rows the caller will receive.
func emitProjected[T, R any](a *app, o *outFlags, title string, t *report.Table, rows []T, project func(T) R, notes ...string) error {
	if a.outputFormat(o.format) != "json" {
		return a.emit(o, title, t, nil, notes...)
	}
	selected, err := selectedRows(o, t, rows)
	if err != nil {
		return err
	}
	result := make([]R, len(selected))
	for i, v := range selected {
		result[i] = project(v)
	}
	return a.writePage(o, len(rows), result)
}

// emitSummaries renders lists whose table and API already use the same records.
func emitSummaries[T any](a *app, o *outFlags, title string, table *report.Table, rows []T, notes ...string) error {
	return emitRows(a, o, title, table, rows, notes...)
}

// ResultVersions declares the versions accepted across CLI and linked calls.
// Live, collect and export variants render the same underlying rows.
func ResultVersions(operation string) []int {
	switch resultOperation(operation) {
	case "swtele.devices", "swtele.port", "swtele.errors", "swtele.optics", "swtele.route",
		"swtele.endpoints", "swtele.topology", "swtele.topology.peers", "swtele.discover",
		"swtele.assets.hardware", "swtele.assets.optics":
		return []int{2}
	case "swtele.assets.software", "swtele.risk", "swtele.health", "swtele.flap":
		return []int{1, 2}
	default:
		return []int{1}
	}
}

func resultOperation(operation string) string {
	for _, suffix := range []string{".live", ".collect", ".export"} {
		operation = strings.TrimSuffix(operation, suffix)
	}
	return operation
}

// ResultVersion selects the concrete version even if request validation
// failed. A nil detail flag uses the command's default selection.
func ResultVersion(operation string, detail *bool, rule bool) int {
	versions := ResultVersions(operation)
	if len(versions) == 1 {
		return versions[0]
	}
	base := resultOperation(operation)
	if detail != nil && *detail || detail == nil && (base == "swtele.health" || base == "swtele.flap" || base == "swtele.risk" && rule) {
		return 1
	}
	return 2
}

func configureListResult(cmd *cobra.Command) {
	if cmd == nil {
		return
	}
	op := strings.ReplaceAll(cmd.CommandPath(), " ", ".")
	var detail *bool
	if cmd.Flags().Changed("detail") {
		value, _ := cmd.Flags().GetBool("detail")
		detail = &value
	}
	version := ResultVersion(op, detail, cmd.Flags().Changed("rule"))
	if triage, _ := cmd.Flags().GetBool("triage"); op == "swtele.risk" && triage {
		ncli.SetResultSchema(cmd, "swtele.risk.triage.v1")
	} else if op == "swtele.assets.software" && version == 1 {
		ncli.SetResultSchema(cmd, op+".detail.v1")
	} else if version == 2 {
		ncli.SetResultSchema(cmd, op+".v2")
	}
}

type pageMetadata struct {
	Offset     int `json:"offset"`
	Limit      int `json:"limit"`
	Total      int `json:"total"`
	Returned   int `json:"returned"`
	NextOffset int `json:"next_offset,omitempty"`
}

func (o *outFlags) paged() bool {
	return o.command != nil && (o.command.Flags().Changed("offset") || o.command.Flags().Changed("limit"))
}

// Machine lists are unrestricted unless --limit was explicitly requested.
// Clamp before adding the limit to avoid overflowing at MaxInt.
func (o *outFlags) page(total int, machine bool) (int, int, pageMetadata) {
	limit := o.limit
	if machine && (o.command == nil || !o.command.Flags().Changed("limit")) {
		limit = 0
	}
	start, end := min(max(o.offset, 0), total), total
	if limit > 0 && limit < total-start {
		end = start + limit
	}
	meta := pageMetadata{Offset: o.offset, Limit: limit, Total: total, Returned: end - start}
	if end < total {
		meta.NextOffset = end
	}
	return start, end, meta
}

func (a *app) writePage(o *outFlags, total int, result any) error {
	if !o.paged() {
		return a.writeQuery(result)
	}
	_, _, page := o.page(total, true)
	return a.writeQueryEvidence(result, struct {
		*queryFreshness
		Page pageMetadata `json:"page"`
	}{a.freshness, page})
}

func selectedRows[T any](o *outFlags, t *report.Table, rows []T) ([]T, error) {
	if len(rows) != len(t.Rows) {
		return nil, fmt.Errorf("输出行数不一致：%d/%d", len(t.Rows), len(rows))
	}
	start, end, _ := o.page(len(rows), true)
	if o.sort != "" {
		compare, err := rowCompare(t, o.sort, o.desc)
		if err != nil {
			return nil, err
		}
		order := make([]int, len(rows))
		for i := range order {
			order[i] = i
		}
		slices.SortStableFunc(order, func(i, j int) int { return compare(t.Rows[i], t.Rows[j]) })
		ordered := make([]T, end-start)
		for i, n := range order[start:end] {
			ordered[i] = rows[n]
		}
		return ordered, nil
	}
	return rows[start:end], nil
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
	start, end, _ := o.page(len(t.Rows), false)
	shown := &report.Table{Columns: t.Columns, Rows: t.Rows[start:end]}
	switch format {
	case "json":
		return a.writeQuery(data)
	case "csv":
		return render.CSV(a.out(), shown)
	case "markdown", "md":
		doc := report.Document{Title: title, Sections: []report.Section{{Title: title, Table: shown, Text: notes}}}
		return render.Markdown(a.out(), doc)
	case "table", "text", "":
		if len(shown.Rows) == 0 {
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
		if end < len(t.Rows) {
			fmt.Fprintf(a.out(), "……另有 %d 行未显示（--offset %d 继续，--limit 0 显示全部）\n", len(t.Rows)-end, end)
		}
		for _, n := range notes {
			fmt.Fprintln(a.out(), n)
		}
		return nil
	}
	return fmt.Errorf("%w: %s（可选 table、json、csv、markdown）", errFormat, format)
}

func sortTable(t *report.Table, column string, desc bool) error {
	compare, err := rowCompare(t, column, desc)
	if err != nil {
		return err
	}
	slices.SortStableFunc(t.Rows, compare)
	return nil
}

func rowCompare(t *report.Table, column string, desc bool) (func([]string, []string) int, error) {
	col := slices.Index(t.Columns, column)
	if col < 0 {
		return nil, invalid("没有名为 %q 的列（可选：%s）", column, strings.Join(t.Columns, "、"))
	}
	compare := compareCells
	if column == "在线时长" {
		compare = compareUptime
	}
	return func(x, y []string) int {
		a, b := cell(x, col), cell(y, col)
		emptyA, emptyB := a == "" || a == "-", b == "" || b == "-"
		if emptyA != emptyB {
			if emptyA {
				return 1
			}
			return -1
		}
		r := compare(a, b)
		if desc {
			return -r
		}
		return r
	}, nil
}

func compareCells(a, b string) int {
	if a == b {
		return 0
	}
	if ia, e := netip.ParseAddr(a); e == nil {
		if ib, e := netip.ParseAddr(b); e == nil {
			return ia.Compare(ib)
		}
	}
	// Keep large packet counters exact, even above the float64 integer range.
	if x, e := strconv.ParseUint(a, 10, 64); e == nil {
		if y, e := strconv.ParseUint(b, 10, 64); e == nil {
			return cmp.Compare(x, y)
		}
	}
	x, ok := displayNumber(a)
	y, other := displayNumber(b)
	if ok && other {
		return cmp.Compare(x, y)
	}
	if ok != other {
		if ok {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}
func displayNumber(s string) (float64, bool) {
	scale := 1.0
	switch {
	case strings.HasSuffix(s, "%"):
		s = strings.TrimSuffix(s, "%")
	case strings.HasSuffix(s, "G"):
		scale = 1e9
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "M"):
		scale = 1e6
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, " 天前"):
		s = strings.TrimSuffix(s, " 天前")
	}
	v, err := strconv.ParseFloat(s, 64)
	return v * scale, err == nil && !math.IsNaN(v)
}

func cell(row []string, i int) string {
	if i < len(row) {
		return row[i]
	}
	return ""
}

// dataNote tells which batch and observation time a result comes from.
func (s *session) dataNote() string {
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
	return fmt.Sprintf("数据：%s，采集于 %s（%s）", s.sourceLabel(), at, s.clk.zone())
}

func (s *session) sourceLabel() string {
	if s.runtime {
		if s.r.Environment == nil {
			return "设备清单运行数据"
		}
		return "环境 " + s.r.Environment.Name
	}
	return "批次 " + s.v.Ledger.Batch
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
		n, err := strconv.ParseInt(d, 10, 64)
		if err != nil || n < 0 || n > math.MaxInt64/int64(24*time.Hour) {
			return 0, invalid("无效的时长 %q（例如 30d、12h）", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 {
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
	u := strings.TrimSuffix(strings.ToUpper(s), "B")
	if len(u) < 2 {
		return 0, invalid("无效的速率 %q（例如 1G、100M）", s)
	}
	v, err := strconv.ParseFloat(u[:len(u)-1], 64)
	bps := v * mult[u[len(u)-1]]
	// Reject unknown units, non-finite values and out-of-range conversions.
	if err != nil || !(bps >= 1 && bps < 1<<64) {
		return 0, invalid("无效的速率 %q（例如 1G、100M）", s)
	}
	return uint64(bps), nil
}
