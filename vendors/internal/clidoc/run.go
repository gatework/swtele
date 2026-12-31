package clidoc

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/swtele"
)

// Step decodes one command into the dimensions it feeds. S is the vendor's
// decoding state.
type Step[S any] struct {
	Command string
	Dims    []evidence.Dimension
	Decode  func(*Doc, S)
	// DecodeContext replaces Decode for decoders that can be interrupted.
	DecodeContext func(context.Context, *Doc, S) error
	// Prefix makes Command match every command that starts with it, for
	// numbered commands such as "show lacp aggregate1".
	Prefix bool
	// RouteLookup recognizes a strictly scoped device point lookup. Its command
	// label contains no observed device address or VRF.
	RouteLookup func(string) (swtele.RouteObservation, bool)
	// AllowEmpty lets Decode interpret a response with no body.
	// Other steps record an empty_body issue.
	AllowEmpty bool
	// AcceptRejected recognizes a complete answer mislabelled as rejected
	// by a collector. Transport failures and actual CLI rejections always win.
	AcceptRejected func(*Doc) bool
}

// OutputReport contains only declared syntax and diagnostic counts. Family
// is the matched Step's command, or empty for an unregistered command.
type OutputReport struct {
	Index    int // zero-based position in the input capture, independent of decode order
	Family   string
	Status   evidence.Status
	Failure  failure.Code
	Unparsed int
	Issues   map[string]int
}

// Observer receives one report per raw output, including refusals and
// commands without a decoder. Reports contain no device text or identifiers.
type Observer func(OutputReport)

// Run dispatches in declaration order so authoritative sources decode first.
// A repeated command's last answer owns the model, as in capture.Output.
// Earlier answers can still be audited without duplicating facts.
func Run[S any](ctx context.Context, dev *swtele.Device, c capture.Capture, steps []Step[S], newState func(*swtele.Device) S, on Observer) error {
	groups := make([][]int, len(steps))
	last := make(map[string]int, len(c.Outputs))
	for i, out := range c.Outputs {
		step := match(steps, out.Command)
		if step >= 0 {
			groups[step] = append(groups[step], i)
			last[out.Command] = i
			continue
		}
		if on != nil {
			doc, err := open(ctx, dev.Identity.Mgmt.String(), out, nil)
			if err != nil {
				return err
			}
			if doc.Failed() == "" {
				doc.Issue(IssueUnknownCommand, nil)
			}
			status, issues := doc.Finish()
			on(doc.report(i, "", status, issues))
		}
	}
	state := newState(dev)
	var invalidLinks []*swtele.Interface
	for j, group := range groups {
		for _, i := range group {
			out := c.Outputs[i]
			target, st := dev, state
			if last[out.Command] != i && steps[j].RouteLookup == nil {
				if on == nil {
					continue
				}
				target = swtele.New(dev.Identity, out.RecordedAt)
				st = newState(target)
			}
			invalid, err := run(ctx, target, out, i, steps[j], st, on)
			if err != nil {
				return err
			}
			if target == dev {
				invalidLinks = append(invalidLinks, invalid...)
			}
		}
	}
	// A summary table may fill missing fields, but cannot resolve conflicting
	// detail blocks or turn a deleted port into an observed link.
	for _, p := range invalidLinks {
		p.Admin, p.Oper, p.Protocol, p.DownCause = swtele.StateUnknown, swtele.StateUnknown, swtele.StateUnknown, swtele.CauseNone
	}
	if len(dev.L3.Lookups) > 0 {
		dev.UpdateLookupCoverage()
	}
	return ctx.Err()
}

// match prefers an exact command, then the most specific prefix. Decoding
// and profile dimension selection use the same decision.
func match[S any](steps []Step[S], command string) int {
	best := -1
	for i, step := range steps {
		if step.RouteLookup != nil {
			if _, ok := step.RouteLookup(command); ok {
				return i
			}
			continue
		}
		if !step.Prefix && step.Command == command {
			return i
		}
		if step.Prefix && strings.HasPrefix(command, step.Command) &&
			(best < 0 || len(step.Command) > len(steps[best].Command)) {
			best = i
		}
	}
	return best
}

func run[S any](ctx context.Context, dev *swtele.Device, out capture.Output, index int, s Step[S], st S, on Observer) ([]*swtele.Interface, error) {
	doc, err := open(ctx, dev.Identity.Mgmt.String(), out, s.AcceptRejected)
	if err != nil {
		return nil, err
	}
	before := len(dev.L3.Forwarding)
	prefixes := len(dev.L3.Prefixes)
	cpu, memory := len(dev.System.CPU), len(dev.System.Memory)
	if s.RouteLookup != nil {
		obs, _ := s.RouteLookup(out.Command)
		dev.L3.Lookups = append(dev.L3.Lookups, obs)
	}
	if doc.Failed() == "" {
		if doc.Empty() && !s.AllowEmpty {
			doc.Issue(IssueEmptyBody, nil)
		} else if s.DecodeContext != nil {
			if err := s.DecodeContext(ctx, doc, st); err != nil {
				return nil, fmt.Errorf("clidoc: %w", err)
			}
		} else {
			s.Decode(doc, st)
		}
	}
	routing := slices.Contains(s.Dims, swtele.DimForwarding)
	if routing && doc.Failed() == "" {
		checkRouteTables(doc, dev.L3.Forwarding[before:])
	}
	if doc.Failed() == "" && !doc.Empty() {
		doc.checkResources(s.Dims, dev.System.CPU[cpu:], dev.System.Memory[memory:])
		// A timed mapping cannot lend its clock to an untimed port table, or vice versa.
		if out.RecordedAt.IsZero() && slices.Contains(s.Dims, swtele.DimSTP) {
			doc.Degrade(swtele.DimSTP, "missing_observation_time", nil)
		}
	}
	status, issues := doc.Finish()
	for i := prefixes; i < len(dev.L3.Prefixes); i++ {
		dev.L3.Prefixes[i].ObservedAt = out.RecordedAt.UTC()
		dev.L3.Prefixes[i].Coverage = status
	}
	if s.RouteLookup != nil {
		recordLookup(dev, out.RecordedAt, status)
	}
	if routing {
		recordRouteTables(dev, before, out.RecordedAt, status)
	}
	overall := status
	for _, dim := range s.Dims {
		outcome := status
		if local := doc.partial[dim]; len(local) != 0 {
			issues = append(issues, local...)
			outcome = evidence.Worse(status, evidence.StatusPartial)
			overall = outcome
		}
		dev.Observe(dim, outcome)
		dev.Collect(dim, out.RecordedAt)
	}
	dev.Issues = append(dev.Issues, issues...)
	if on != nil {
		on(doc.report(index, s.Command, overall, issues))
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("clidoc: %w", err)
	}
	return doc.invalidLinks, nil
}

func (d *Doc) report(index int, family string, status evidence.Status, issues []evidence.Issue) OutputReport {
	r := OutputReport{Index: index, Family: family, Status: status, Failure: d.failure, Unparsed: d.cursor.UnparsedCount()}
	if len(issues) > 0 {
		r.Issues = make(map[string]int, len(issues))
		for _, issue := range issues {
			r.Issues[issue.Code] += max(1, issue.Count)
		}
	}
	return r
}

// NewPrefixStep returns a step decoding every command starting with
// prefix.
func NewPrefixStep[S any](prefix string, decode func(*Doc, S), dims ...evidence.Dimension) Step[S] {
	return Step[S]{Command: prefix, Dims: dims, Decode: decode, Prefix: true}
}

// Commands returns the commands of steps, in order.
func Commands[S any](steps []Step[S]) []string {
	out := make([]string, len(steps))
	for i, s := range steps {
		out[i] = s.Command
	}
	return out
}

// Feeds returns the dimensions the steps decode command into.
func Feeds[S any](steps []Step[S], command string) []evidence.Dimension {
	if i := match(steps, command); i >= 0 {
		return slices.Clone(steps[i].Dims)
	}
	return nil
}

// NewStep returns the step decoding command into dims.
func NewStep[S any](command string, decode func(*Doc, S), dims ...evidence.Dimension) Step[S] {
	return Step[S]{Command: command, Dims: dims, Decode: decode}
}

// WithEmptyBody accepts a silent success for commands with no rows.
func (s Step[S]) WithEmptyBody() Step[S] { s.AllowEmpty = true; return s }
