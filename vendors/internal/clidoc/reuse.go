package clidoc

import (
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/parse"
)

// RejectedOutput checks only the first two substantive body lines, matching
// the decoder's CLI rejection policy without indexing a large routing table.
func RejectedOutput(o capture.Output) bool {
	var sample [2]parse.Line
	n := 0
	for line := range strings.SplitSeq(o.Raw, "\n") {
		s := strings.TrimSpace(strings.Trim(line, "\x00\r"))
		if s == "" || s == "^" || s == o.Command || strings.HasSuffix(s, "> "+o.Command) {
			continue
		}
		sample[n].Text = s
		n++
		if n == len(sample) {
			break
		}
	}
	return rejected(sample[:n])
}
