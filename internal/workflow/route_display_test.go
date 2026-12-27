package workflow

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

type routeDisplaySource struct {
	Source
	capture capture.Capture
	reads   int
}

func (s *routeDisplaySource) Load(context.Context, netip.Addr) (capture.Capture, error) {
	s.reads++
	return s.capture, nil
}

type routeDisplayDecoder struct {
	Decoder
	device *swtele.Device
	calls  int
}

func (d *routeDisplayDecoder) Decode(context.Context, device.Device, capture.Capture) (*swtele.Device, error) {
	d.calls++
	return d.device, nil
}

func TestRouteDisplayVerifiesVendorFieldsWithoutChangingTheDecision(t *testing.T) {
	t.Parallel()
	cases := []string{
		"receipt", "whole input", "missing evidence", "unavailable receipt", "different digest", "different command time", "different table time",
		"foreign VRF", "foreign family", "different prefix", "different protocol", "different port", "different next hop",
		"conflicting frozen preference", "conflicting frozen metric", "conflicting tuple", "conflicting reported protocol",
		"conflicting reported port", "conflicting reported hop", "different publisher", "different from",
		"defeated candidate", "unselected", "ambiguous", "other owner",
	}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			at := time.Unix(1700000000, 0).UTC()
			id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}
			o := capture.Output{Command: "show routes", Raw: "frozen", RecordedAt: at}
			src := &routeDisplaySource{capture: capture.Capture{Host: id.Mgmt, Outputs: []capture.Output{o}}}
			rc := cache.CommandReceipt{Command: o.Command, Digest: o.Digest(), ObservedAt: at}
			p := netip.MustParsePrefix("198.51.100.0/24")
			old := swtele.NextHop{Action: "via", Interface: "GigabitEthernet1/1", Address: netip.MustParseAddr("192.0.2.2")}
			seen := old
			seen.Interface = "Gi1/1"
			seen.Reported = swtele.ReportedRouteFields{Protocol: "O_ASE1", Interface: "GE1/1", NextHop: old.Address.String()}
			seen.Preference, seen.Metric = swtele.Some(uint64(150)), swtele.Some(uint64(25))
			switch name {
			case "conflicting frozen preference":
				old.Preference = swtele.Some(uint64(100))
			case "conflicting frozen metric":
				old.Metric = swtele.Some(uint64(8))
			case "conflicting tuple":
				old.CostTuple, seen.CostTuple = "0/5", "5/0"
			case "conflicting reported protocol":
				old.Reported.Protocol = "O_ASE2"
			case "conflicting reported port":
				old.Reported.Interface = "Eth1/1"
			case "conflicting reported hop":
				old.Reported.NextHop = "192.0.2.99"
			case "different publisher":
				old.AdvertisingRouter, seen.AdvertisingRouter = id.Mgmt, old.Address
			case "different from":
				old.ReportedFrom, seen.ReportedFrom = id.Mgmt, old.Address
			}
			entry := swtele.ForwardingEntry{Protocol: swtele.ProtoOSPF, Prefix: p, Selected: swtele.Some(true), NextHops: []swtele.NextHop{old}}
			frozen := swtele.New(id, at)
			frozen.L3.Forwarding = []swtele.ForwardingTable{{VRF: "blue", Family: "ipv4", ObservedAt: at, Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{entry}}}
			model := swtele.New(id, at)
			table := frozen.L3.Forwarding[0]
			switch name {
			case "unavailable receipt":
				rc.Source = cache.SourceUnavailable
			case "different digest":
				rc.Digest = evidence.DigestOf([]byte("changed"))
			case "different command time":
				rc.ObservedAt = at.Add(time.Second)
			case "different table time":
				table.ObservedAt = at.Add(time.Second)
			case "foreign VRF":
				table.VRF = "red"
			case "foreign family":
				table.Family = "ipv6"
			case "different prefix":
				entry.Prefix = netip.MustParsePrefix("198.51.100.0/25")
			case "different protocol":
				entry.Protocol = swtele.ProtoBGP
			case "different port":
				seen.Interface = "Gi1/2"
			case "different next hop":
				seen.Address = netip.MustParseAddr("192.0.2.4")
			case "unselected":
				entry.Selected = swtele.Some(false)
			case "other owner":
				src.capture.Host = netip.MustParseAddr("192.0.2.3")
			}
			entry.NextHops = []swtele.NextHop{seen}
			if name == "ambiguous" {
				other := seen
				other.Metric = swtele.Some(uint64(99))
				entry.NextHops = append(entry.NextHops, other)
			}
			table.Entries = []swtele.ForwardingEntry{entry}
			if name == "defeated candidate" {
				original := &table.Entries[0]
				original.Candidate, original.Selected = true, swtele.Opt[bool]{}
				winner := *original
				better := seen
				better.Address = netip.MustParseAddr("192.0.2.99")
				better.Preference = swtele.Some(uint64(10))
				winner.NextHops = []swtele.NextHop{better}
				table.Entries = append(table.Entries, winner)
			}
			model.L3.Forwarding = []swtele.ForwardingTable{table}
			v := &View{Ledger: ledger.New("test", at, []*swtele.Device{frozen}), Manifest: ledger.Manifest{Batch: "test", Source: "snapshot"}}
			switch name {
			case "whole input":
				digest, err := ledger.InputDigest(src.capture)
				if err != nil {
					t.Fatal(err)
				}
				v.Manifest.Inputs = map[string]evidence.Digest{id.Mgmt.String(): digest}
			case "missing evidence":
			default:
				frozen.Acquisition = map[evidence.Dimension]cache.DimensionReceipt{swtele.DimForwarding: {Commands: []cache.CommandReceipt{rc}}}
			}
			decoder := &routeDisplayDecoder{device: model}
			app := &App{Decoder: decoder, OpenSource: func(string) (Source, error) { return src, nil }}
			display := app.RouteDisplay(v)
			for range 2 {
				got := display.NextHop(t.Context(), id.Mgmt, "blue", p, swtele.ProtoOSPF, old)
				want := old
				if name == "receipt" || name == "whole input" {
					want.Preference, want.Metric, want.Reported = seen.Preference, seen.Metric, seen.Reported
				}
				if got != want {
					t.Fatalf("unexpected display fields: got %+v, want %+v", got, want)
				}
			}
			if src.reads > 1 || decoder.calls > 1 || frozen.L3.Forwarding[0].Entries[0].NextHops[0] != old {
				t.Fatalf("observations changed or were re-read: %d reads, %d decodes", src.reads, decoder.calls)
			}
		})
	}
}
