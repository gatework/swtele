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

	ncli "github.com/gatework/netops/cli"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/report"
	"github.com/gatework/netops/report/render"
	"github.com/gatework/netops/term"
)

// outFlags are the output options every listing command takes.
type outFlags struct {
	command *cobra.Command
	schema  string
	format  string
	sort    string
	desc    bool
	limit   int
}

func addFormats(cmd *cobra.Command, target *string, defaultFormat string, formats ...string) {
	cmd.Flags().StringVar(target, "format", defaultFormat, "输出格式："+strings.Join(formats, "、"))
	cmd.Flags().Lookup("format").Annotations = map[string][]string{"formats": formats}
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
	return a.writeQuery(shown)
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
	return writeListResult(a, o, result)
}

// emitSummaries renders lists whose table and API already use the same records.
func emitSummaries[T any](a *app, o *outFlags, title string, table *report.Table, rows []T, notes ...string) error {
	if a.outputFormat(o.format) != "json" {
		return a.emit(o, title, table, nil, notes...)
	}
	shown, err := selectedRows(o, table, rows)
	if err != nil {
		return err
	}
	return writeListResult(a, o, shown)
}

// v2 list results contain one compact record per displayed row.
func writeListResult(a *app, o *outFlags, result any) error {
	schema := cmp.Or(o.schema, strings.ReplaceAll(o.command.CommandPath(), " ", ".")+".v2")
	return ncli.WriteResult(o.command.OutOrStdout(), schema, result, a.freshness)
}

func selectedRows[T any](o *outFlags, t *report.Table, rows []T) ([]T, error) {
	if len(rows) != len(t.Rows) {
		return nil, fmt.Errorf("输出行数不一致：%d/%d", len(t.Rows), len(rows))
	}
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
		ordered := make([]T, len(rows))
		for i, n := range order {
			ordered[i] = rows[n]
		}
		rows = ordered
	}
	if o.limit > 0 && o.command != nil && o.command.Flags().Changed("limit") {
		rows = rows[:min(o.limit, len(rows))]
	}
	return rows, nil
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
		return a.writeQuery(data)
	case "csv":
		return render.CSV(a.out(), shown)
	case "markdown", "md":
		doc := report.Document{Title: title, Sections: []report.Section{{Title: title, Table: shown, Text: notes}}}
		return render.Markdown(a.out(), doc)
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
