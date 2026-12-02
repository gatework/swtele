package clidoc

import (
	"github.com/gatework/netops/facts"
	"github.com/gatework/netops/failure"

	"github.com/gatework/swtele"
)

// VersionFacts applies the NetOps template to this response body. Some
// platforms have a second inventory command; only the captured lines belong here.
func (d *Doc) VersionFacts(platform string) facts.Facts {
	probe, _ := facts.Lookup(platform)
	lines := make([]string, len(d.Lines))
	for i, line := range d.Lines {
		lines[i] = line.Text
	}
	f, _ := probe.Parse(lines)
	return f
}

// RecordVersion keeps independently decoded identity fields even when the
// command omitted the software version. A body with no usable facts fails.
func (d *Doc) RecordVersion(sys *swtele.System, f facts.Facts) {
	uptime := Duration(f.Uptime)
	if f.Hostname != "" {
		sys.Hostname = f.Hostname
	}
	if f.Model != "" {
		sys.Model = f.Model
	}
	if f.Serial != "" {
		sys.Serial = f.Serial
	}
	if uptime.OK {
		sys.Uptime = uptime
	}
	switch {
	case f.Version != "":
		sys.Version = f.Version
	case f.Hostname != "" || f.Model != "" || f.Serial != "" || uptime.OK:
		d.Issue("missing_version", nil)
	default:
		d.failure = failure.CodeIncomplete
		d.scan.Fail("missing_version")
	}
}
