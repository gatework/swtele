package clidoc

import (
	"strings"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/facts"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/swtele"
)

const missingVersion = "missing_version"

// NewVersionStep keeps the required system identity check when the response has no body.
func NewVersionStep[S any](command string, decode func(*Doc, S)) Step[S] {
	s := NewStep(command, decode, swtele.DimSystem, swtele.DimVersion)
	s.AllowEmpty = true
	return s
}

// VersionFacts applies the NetOps template to this response body. Some
// platforms have a second inventory command; only the captured lines belong here.
func (d *Doc) VersionFacts(platform string) facts.Facts {
	probe, ok := profiles.Facts(platform)
	if !ok {
		return facts.Facts{}
	}
	lines := make([]string, len(d.Lines))
	for i, line := range d.Lines {
		lines[i] = line.Text
	}
	outputs := make([]string, len(probe.Commands))
	outputs[0] = strings.Join(lines, "\n")
	f, _ := probe.Parse(outputs)
	return f
}

// RecordVersion keeps independently decoded identity fields even when the
// command omitted the software version. A body with no usable facts fails.
func (d *Doc) RecordVersion(sys *swtele.System, f facts.Facts) {
	uptime := Duration(f.Uptime)
	if !Null(f.Hostname) {
		sys.Hostname = f.Hostname
	}
	if !Null(f.Model) {
		sys.Model = f.Model
	}
	if !Null(f.Serial) {
		sys.Serial = f.Serial
	}
	if uptime.OK {
		sys.Uptime = uptime
	}
	switch {
	case !Null(f.Version):
		sys.Version = f.Version
		if !uptime.OK {
			d.Issue("missing_uptime", nil)
		}
	case !Null(f.Hostname) || !Null(f.Model) || !Null(f.Serial) || uptime.OK:
		d.Issue(missingVersion, nil)
	default:
		if d.Empty() {
			d.Issue(IssueEmptyBody, nil)
		}
		d.failure = failure.CodeIncomplete
		d.scan.Fail(missingVersion)
	}
}
