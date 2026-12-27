package vendors

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

func TestDriverRoutingReadsFeedTheirDeclaredDimensions(t *testing.T) {
	t.Parallel()
	dimensions := map[string]evidence.Dimension{
		"table": swtele.DimForwarding, "bgp": swtele.DimBGP, "ospf": swtele.DimOSPF,
		"lldp": swtele.DimNeighbors, "cdp": swtele.DimNeighbors,
	}
	for key, name := range decoders {
		probes := routingProbes[key]
		if len(probes) == 0 {
			t.Fatalf("missing driver catalog for %s", key)
		}
		for _, probe := range probes {
			if !slices.Contains(feeds(name, probe.command), dimensions[probe.kind]) {
				t.Errorf("%s %q does not decode %s", key, probe.command, probe.kind)
			}
			if slices.Contains(telemetryCommands[key], probe.command) {
				t.Errorf("%s %q duplicates a driver declaration", key, probe.command)
			}
		}
	}
}

func TestOptionalBGPSummaryScope(t *testing.T) {
	t.Parallel()
	bgp := []evidence.Dimension{swtele.DimBGP}
	for _, tc := range []struct {
		key     string
		profile RuntimeProfile
		want    []string
	}{
		{"cisco_xe", RuntimeProfile{Stored: true}, []string{"show ip bgp summary"}},
		{"ios", RuntimeProfile{Extra: true}, []string{"show ip bgp summary", "show bgp ipv6 unicast summary"}},
		{"h3c", RuntimeProfile{}, nil},
		{"h3c", RuntimeProfile{Stored: true}, []string{"display bgp peer ipv4 unicast"}},
	} {
		got := tc.profile.ProbeCommands(device.Device{Platform: tc.key}, bgp)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s %+v: %v, want %v", tc.key, tc.profile, got, tc.want)
		}
	}
}
