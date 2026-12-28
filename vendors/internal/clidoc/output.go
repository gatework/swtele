package clidoc

import (
	"context"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
)

// Issue codes.
const (
	IssueUnknownCommand = "unknown_command"
	IssueRejected       = "command_rejected"
	IssueFailed         = "command_failed"
	IssueEmptyBody      = "empty_body"
	IssueMismatch       = "count_mismatch"
	IssueValue          = "bad_value"
)

// rejections are the bodies CLIs print for a command they refuse.
var rejections = regexp.MustCompile(`^\s*(?:% ?(?:Unrecognized command|Invalid (?:input|command)|Incomplete command|Too many parameters|Wrong parameter|Ambiguous command)|\^-+unrecognized keyword|Error: unknown command|Unknown command|Invalid syntax\.?\s*$|Invalid command[.!]?\s*$)`)

// menuPrompt matches the menu prompts of Alteon, which change with the
// menu: ">> Standalone ADC - Information#", ">> Port 1 Statistics#".
var menuPrompt = regexp.MustCompile(`^>> .*#$`)

var promptLike = capture.PromptLike()

func isPrompt(line string) bool {
	return promptLike(line) || menuPrompt.MatchString(strings.TrimSpace(line))
}

// Doc is one command output being decoded.
type Doc struct {
	Command string
	Source  evidence.SourceRef
	// Lines are the body lines, without echo and prompt, in order.
	Lines []parse.Line

	cursor  *parse.Cursor
	scan    *parse.Scanner
	failed  string
	failure failure.Code
	// Local errors limit only the named dimension of a multi-purpose command.
	partial        map[evidence.Dimension][]evidence.Issue
	seenInterfaces map[*swtele.Interface]bool
	beforeSummary  map[*swtele.Interface]linkState
	invalidLinks   []*swtele.Interface
}

// open prepares output o of device. A transport failure, or a body the CLI
// rejected, makes Failed return its code; the decoder then stops.
func open(ctx context.Context, device string, o capture.Output, acceptRejected func(*Doc) bool) (*Doc, error) {
	text := o.Raw
	if strings.ContainsAny(text, "\r\x00") {
		text = o.Normalized()
	}
	content, err := parse.New(ctx, text, parse.Limits{})
	if err != nil {
		return nil, capture.ParseError("clidoc: index", err)
	}
	src := o.Ref(device)
	d := &Doc{Command: o.Command, Source: src, cursor: content.Cursor(), scan: parse.NewScanner(src)}
	body, err := o.Body(ctx, isPrompt)
	if err != nil {
		return nil, capture.ParseError("clidoc: body", err)
	}
	if n := content.Len(); n > 0 {
		_ = d.cursor.Mark(1, n) // everything outside the body is parsed
	}
	if len(body) > 0 {
		_ = d.cursor.Unmark(body[0].Number, body[len(body)-1].Number)
	}
	for _, l := range body {
		if strings.TrimSpace(l.Text) == "" {
			_ = d.cursor.Mark(l.Number, l.Number)
		}
	}
	// PAN-OS echoes "user@host(role)> command" on the first line.
	if len(body) > 0 && strings.HasSuffix(strings.TrimSpace(body[0].Text), "> "+o.Command) {
		_ = d.cursor.Mark(body[0].Number, body[0].Number)
		body = body[1:]
	}
	d.Lines = body
	switch {
	case !o.OK() && (o.Failure != failure.CodeRejected || acceptRejected == nil || !acceptRejected(d) || rejected(body)):
		d.failure = o.Failure
		if !d.failure.Valid() {
			d.failure = failure.CodeInternal
		}
		d.fail(IssueFailed)
	case rejected(body):
		d.failure = failure.CodeRejected
		d.fail(IssueRejected)
	}
	return d, nil
}

// rejected reports a CLI refusal in the first lines of a body; a caret
// line pointing at the bad keyword may come first.
func rejected(body []parse.Line) bool {
	seen := 0
	for _, l := range body {
		text := strings.TrimSpace(l.Text)
		if text == "" || text == "^" {
			continue
		}
		if rejections.MatchString(l.Text) {
			return true
		}
		if seen++; seen == 2 {
			return false
		}
	}
	return false
}

// Failed returns the failure code, or "" for a usable output.
func (d *Doc) Failed() string { return d.failed }

// Empty reports a body without any text.
func (d *Doc) Empty() bool {
	for _, l := range d.Lines {
		if strings.TrimSpace(l.Text) != "" {
			return false
		}
	}
	return true
}

// Mark flags lines as understood.
func (d *Doc) Mark(lines ...parse.Line) {
	for _, l := range lines {
		_ = d.cursor.Mark(l.Number, l.Number)
	}
}

// MarkMatching flags every body line matching re, such as legends.
func (d *Doc) MarkMatching(re *regexp.Regexp) {
	for _, l := range d.Lines {
		if re.MatchString(l.Text) {
			d.Mark(l)
		}
	}
}

// Issue records a problem at line l (nil for the whole output).
func (d *Doc) Issue(code string, l *parse.Line, fields ...evidence.Field) {
	n := 0
	if l != nil {
		n = l.Number
	}
	d.scan.Issue(code, n, fields...)
}

// Degrade marks a recognized but invalid field, or a missing required fact.
// Unknown syntax and command failures still apply to every dimension.
func (d *Doc) Degrade(dim evidence.Dimension, code string, l *parse.Line) {
	if d.partial == nil {
		d.partial = make(map[evidence.Dimension][]evidence.Issue)
	}
	source := d.Source
	if l != nil {
		source = source.At(l.Number)
	}
	d.partial[dim] = append(d.partial[dim], evidence.Issue{
		Code: code, Source: &source, Fields: []evidence.Field{{Key: "dimension", Value: string(dim)}},
	})
}

// InterfaceBlock records a detailed interface header in this output only.
// Interfaces.Ensure already maps alternative spellings to the same pointer.
func (d *Doc) InterfaceBlock(port *swtele.Interface, header parse.Line, valid bool) {
	if d.seenInterfaces == nil {
		d.seenInterfaces = make(map[*swtele.Interface]bool)
	}
	if !valid || d.seenInterfaces[port] {
		d.Degrade(swtele.DimInterfaces, IssueValue, &header)
		d.invalidLinks = append(d.invalidLinks, port)
	}
	d.seenInterfaces[port] = true
}

type linkState struct {
	admin, oper, protocol swtele.State
	cause                 swtele.DownCause
}

// InterfaceSummary allows a summary to fill gaps in a more authoritative
// observation. Duplicate rows must not pick a winner by their display order.
// Restore only the link fields, leaving measurements from other columns intact.
func (d *Doc) InterfaceSummary(p *swtele.Interface, line parse.Line, admin, oper swtele.State) bool {
	if d.beforeSummary == nil {
		d.beforeSummary = make(map[*swtele.Interface]linkState)
	}
	if original, duplicate := d.beforeSummary[p]; duplicate {
		p.Admin, p.Oper, p.Protocol, p.DownCause = original.admin, original.oper, original.protocol, original.cause
		d.Degrade(swtele.DimInterfaces, IssueValue, &line)
		return false
	}
	d.beforeSummary[p] = linkState{admin: p.Admin, oper: p.Oper, protocol: p.Protocol, cause: p.DownCause}
	if stateConflict(p.Admin, admin) || stateConflict(p.Oper, oper) {
		d.Degrade(swtele.DimInterfaces, IssueValue, &line)
		return false
	}
	return true
}

func stateConflict(a, b swtele.State) bool {
	return a != swtele.StateUnknown && b != swtele.StateUnknown && a != b
}

// CheckCount consumes a labelled total and compares it with decoded records.
// A present zero is evidence, even when the body contained some records.
func (d *Doc) CheckCount(label string, actual int) {
	d.CheckSectionCount(d.Lines, label, actual)
}

// CheckSectionCount compares a total with rows in the same process or VRF.
func (d *Doc) CheckSectionCount(lines []parse.Line, label string, actual int) {
	for _, line := range lines {
		key, value, ok := Label(line.Text)
		if !ok || !strings.EqualFold(key, label) {
			continue
		}
		d.Mark(line)
		n := Int(strings.TrimSuffix(value, "."))
		if !n.OK || n.V < 0 {
			d.Issue(IssueValue, &line)
		} else if n.V != actual {
			d.Issue(IssueMismatch, &line)
		}
	}
}

// Finish records unconsumed lines and returns the status and issues.
func (d *Doc) Finish() (evidence.Status, []evidence.Issue) {
	d.scan.Unparsed(d.cursor, 5)
	return d.scan.Status(true), d.scan.Issues()
}

// Unparsed returns the texts of up to n unconsumed lines, for corpus
// diagnostics only: they are device text and never enter issues.
func (d *Doc) Unparsed(n int) []string {
	var out []string
	for l := range d.cursor.Unparsed() {
		if len(out) == n {
			break
		}
		out = append(out, l.Text)
	}
	return out
}

// Blocks splits the body at lines for which start is true; each block
// begins with its start line. Lines before the first start are returned
// as the preamble.
func (d *Doc) Blocks(start func(string) bool) (preamble []parse.Line, blocks [][]parse.Line) {
	first := -1
	for n, l := range d.Lines {
		if !start(l.Text) {
			continue
		}
		if first < 0 {
			preamble = d.Lines[:n:n]
		} else {
			blocks = append(blocks, d.Lines[first:n:n])
		}
		first = n
	}
	if first < 0 {
		return d.Lines, nil
	}
	blocks = append(blocks, d.Lines[first:])
	return preamble, blocks
}

func (d *Doc) fail(code string) {
	d.failed = code
	d.scan.Fail(code)
	for _, l := range d.Lines {
		_ = d.cursor.Mark(l.Number, l.Number)
	}
}
