package clidoc

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/gatework/netops/v2/parse"
)

// Header is one spelling of a table header: the labels, left to right.
type Header []string

// Table is a fixed-width table found in a body.
type Table struct {
	// Variant is the index of the matching header spelling.
	Variant int
	Header  parse.Line
	Rows    []parse.Line
	cols    parse.Columns
}

// FindTable locates the first line at or after from that carries every
// label of one of variants, and collects the rows after it until a line
// for which end returns true (nil ends at the first blank line). It marks
// the header; callers mark the rows they successfully decode.
func (d *Doc) FindTable(from int, end func(string) bool, variants ...Header) (t Table, next int, ok bool) {
	if end == nil {
		end = func(s string) bool { return strings.TrimSpace(s) == "" }
	}
	for i := from; i < len(d.Lines); i++ {
		for v, labels := range variants {
			cols, found := parse.HeaderColumns(d.Lines[i].Text, labels...)
			if !found || !startsWithLabel(d.Lines[i].Text, labels[0]) {
				continue
			}
			t = Table{Variant: v, Header: d.Lines[i], cols: cols}
			d.Mark(d.Lines[i])
			j := i + 1
			for j < len(d.Lines) && !end(d.Lines[j].Text) {
				j++
			}
			t.Rows = d.Lines[i+1 : j : j]
			return t, j, true
		}
	}
	return Table{}, len(d.Lines), false
}

// startsWithLabel rejects a line where the first label is not the first
// word, so that prose mentioning the labels is not taken for a header.
func startsWithLabel(line, first string) bool {
	return strings.HasPrefix(strings.TrimSpace(line), first)
}

// Cells slices a row by the header offsets.
func (t Table) Cells(row string) []string { return t.cols.Cells(row) }

// Some Cisco tables print the header and rows with different widths. VLAN
// and duplex delimit the free-form description and media columns in that layout.
var ciscoStatusRow = regexp.MustCompile(`(?i)^\s*(\S+)(?:\s+(.+?))?\s+(\S+)\s+(\d+|routed|trunk|unassigned|--)\s+((?:a-)?(?:auto|full|half)|--)\s+(\S+)\s+(.+?)\s*$`)

// CiscoStatusCells returns Port, Name, Status, Vlan, Duplex, Speed and Type
// for a Cisco interface status row. Additional VLAN or duplex spellings still
// use the column positions reported by the device.
func CiscoStatusCells(cols parse.Columns, row string) []string {
	cells := cols.Cells(row)
	if alignedCiscoStatus(row, cells) {
		return cells
	}
	if m := ciscoStatusRow.FindStringSubmatch(row); m != nil {
		m[2] = strings.TrimSpace(m[2])
		return m[1:]
	}
	return cells
}

// A description or media name may itself contain text such as "uplink 10 full".
// Trust declared column boundaries when they leave the scalar fields and words intact.
func alignedCiscoStatus(row string, cells []string) bool {
	for i, cell := range cells {
		if i != 1 && i != 6 && (cell == "" || strings.ContainsAny(cell, " \t")) {
			return false
		}
		if cell == "" {
			continue
		}
		rest, ok := strings.CutPrefix(strings.TrimLeft(row, " \t"), cell)
		if !ok || rest != "" && rest[0] != ' ' && rest[0] != '\t' {
			return false
		}
		row = rest
	}
	return len(cells) == 7
}

// Fields splits a row on whitespace into at most n fields; the last field
// keeps the rest of the row. Use it where values may overflow their
// column but only the last column can contain spaces.
func Fields(row string, n int) []string {
	if n <= 0 {
		return strings.Fields(row)
	}
	row = strings.TrimSpace(row)
	if row == "" {
		return nil
	}
	fields := make([]string, 0, min(n, (len(row)+1)/2))
	for row != "" {
		if len(fields) == n-1 {
			return append(fields, row)
		}
		end := strings.IndexFunc(row, unicode.IsSpace)
		if end < 0 {
			return append(fields, row)
		}
		fields = append(fields, row[:end])
		row = strings.TrimLeftFunc(row[end:], unicode.IsSpace)
	}
	return fields
}

// Rule reports a separator line such as "-----" or "=====".
func Rule(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && strings.Trim(s, "-=+* ") == ""
}

// Label splits "label : value" or "label: value", trimming both.
func Label(s string) (label, value string, ok bool) {
	return parse.SplitLabel(s, ":")
}
