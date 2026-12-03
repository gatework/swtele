package cli

import (
	"testing"

	"github.com/gatework/swtele/path"
)

func TestEndpointAndPathOutcomes(t *testing.T) {
	for _, tc := range []struct {
		levels []string
		want   string
	}{{[]string{"exact", "wireless_ap"}, "ok"}, {[]string{"exact", "ambiguous", "unknown"}, "partial"}, {[]string{"candidate"}, "partial"}} {
		var rows locations
		for _, l := range tc.levels {
			rows = append(rows, located{Level: l})
		}
		if got := rows.ResultStatus(); got != tc.want {
			t.Errorf("%v: %v", tc.levels, got)
		}
	}
	for _, p := range []path.Result{{Status: path.Partial}, {Status: path.Unlocated}, {Status: path.Found, GatewayUnchecked: true}, {Status: path.Found, RoutesTruncated: true}, {Status: path.Found, Hops: []path.Hop{{Unchecked: true}}}, {Status: path.Found, Routes: []path.RouteBranch{{Delivered: true}, {Delivered: false}}}} {
		if got := p.ResultStatus(); got != "partial" {
			t.Errorf("%+v = %s", p, got)
		}
	}
}
