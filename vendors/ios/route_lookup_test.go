package ios_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func pointOutput(cmd, body string, delay time.Duration) capture.Output {
	return capture.Output{Command: cmd, Prompt: "lab#", Raw: cmd + "\n" + body + "\nlab#", RecordedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Add(delay)}
}

func TestIOSPointLookupSeparatesRIBAndCEF(t *testing.T) {
	t.Parallel()
	dst := netip.MustParseAddr("192.0.2.101")
	const rib = "Routing entry for 192.0.2.0/24\n  Known via \"connected\", distance 0, metric 0 (connected, via interface)\n  Routing Descriptor Blocks:\n  * directly connected, via Vlan8\n      Route metric is 0, traffic share count is 1"
	const cef = "192.0.2.101/32\n  attached to Vlan8"
	newer := pointOutput("sh ip cef 192.0.2.101", cef, time.Minute)
	full := pointOutput("show ip cef 192.0.2.101", "192.0.2.0/24\n  attached to Vlan9", 0)
	r := pointOutput("sh ip route 192.0.2.101", rib, 0)
	stale := pointOutput(newer.Command, "192.0.2.0/24\n  attached to Vlan7", 0)
	c := capture.Capture{Outputs: []capture.Output{r, newer, full, stale}}
	d, err := vendors.Decode(t.Context(), device.Device{}, c, vendors.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.L3.Forwarding) != 0 || d.Coverage.Status(swtele.DimForwarding) != evidence.StatusNotRequested || d.Coverage.Status(swtele.DimRouteLookups) != evidence.StatusComplete {
		t.Fatalf("point lookup changed full table coverage: %+v", d.Coverage)
	}
	obs := d.L3.LookupObservations(dst, "default")
	if len(obs) != 2 || len(d.L3.LookupObservations(netip.MustParseAddr("192.0.2.102"), "")) != 0 || len(d.L3.LookupObservations(dst, "red")) != 0 {
		t.Fatalf("scoping: %+v", obs)
	}
	for _, o := range obs {
		e := o.Entry
		if o.Coverage != evidence.StatusComplete || len(e.NextHops) != 1 || e.NextHops[0].Action != "connected" || e.NextHops[0].Interface != "Vlan8" {
			t.Fatalf("point answer: %+v", o)
		}
		h := e.NextHops[0]
		switch o.Source {
		case "rib":
			if e.Prefix.Bits() != 24 || !e.Selected.Or(false) || e.Protocol != "connected" || h.Metric != swtele.Some(uint64(0)) || h.Preference != h.Metric {
				t.Fatalf("rib: %+v", o)
			}
		case "cef":
			if e.Prefix.Bits() != 32 || !e.Installed.Or(false) || e.Protocol != "" || h.Metric.OK || h.Preference.OK || o.ObservedAt != newer.RecordedAt {
				t.Fatalf("cef: %+v", o)
			}
		default:
			t.Fatalf("source %s", o.Source)
		}
	}
}

func TestIOSPointLookupPreservesDescriptorSourcesAndCoverage(t *testing.T) {
	t.Parallel()
	dst := netip.MustParseAddr("203.0.113.8")
	header := "Routing entry for 203.0.113.0/24\n Known via \"ospf 10\", distance 110, metric 24, type intra area\n Routing Descriptor Blocks:\n"
	body := header + " * 192.0.2.1, from 198.51.100.1, 00:02:08 ago, via Gi1/1\n  Route metric is 24, traffic share count is 1\n  192.0.2.2, from 198.51.100.2, 00:03:04 ago, via Gi1/2\n  Route metric is 25, traffic share count is 1\n  Advertising Router: 198.51.100.22"
	for _, tc := range []struct {
		cmd, body string
		status    evidence.Status
		paths     int
	}{
		{"show ip route vrf blue 203.0.113.8", body, evidence.StatusComplete, 2},
		{"sh ip route vrf blue 203.0.113.8", header, evidence.StatusPartial, 0},
		{"sh ip route vrf blue 203.0.113.8", "% Network not in table", evidence.StatusComplete, 0},
		{"sh ip route vrf blue 203.0.113.8", "% Invalid input detected at '^' marker.", evidence.StatusFailed, 0},
		{"sh ip cef vrf blue 203.0.113.8", "198.51.100.0/24\n attached to Vlan9", evidence.StatusPartial, 0},
	} {
		d, err := vendors.Decode(t.Context(), device.Device{Platform: "ios"}, capture.Capture{Outputs: []capture.Output{pointOutput(tc.cmd, tc.body, 0)}}, vendors.Options{})
		if err != nil {
			t.Fatal(err)
		}
		obs := d.L3.LookupObservations(dst, "blue")
		if len(d.L3.Forwarding) != 0 || len(obs) != 1 || obs[0].Coverage != tc.status || len(obs[0].Entry.NextHops) != tc.paths {
			t.Fatalf("%s: %+v", tc.cmd, obs)
		}
		if tc.paths == 2 {
			a, b := obs[0].Entry.NextHops[0], obs[0].Entry.NextHops[1]
			if a.Preference.Or(0) != 110 || b.Metric.Or(0) != 25 || a.Metric.Or(0) != 24 || a.ReportedFrom.String() != "198.51.100.1" || b.ReportedFrom.String() != "198.51.100.2" || a.AdvertisingRouter.IsValid() || b.AdvertisingRouter.String() != "198.51.100.22" {
				t.Fatalf("path-specific attributes: %+v", obs)
			}
		}
	}
}
