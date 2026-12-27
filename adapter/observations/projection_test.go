package observations_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netparse/observation"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/overlay"
)

func projection(snap observation.Snapshot) (observation.Projection, []observation.Step) {
	lookup := map[evidence.Dimension]int{}
	var steps []observation.Step
	if snap.Kind == observation.Fabric {
		for _, d := range []evidence.Dimension{"configuration", "macs", "mac_ips", "l2routes", "vpc", "nve_peers", "nve_vnis"} {
			if !slices.ContainsFunc(snap.Evidence, func(e observation.Evidence) bool { return e.Dimension == d }) {
				snap.Evidence = append(snap.Evidence, observation.Evidence{Dimension: d, At: snap.At, Device: snap.Evidence[0].Device, Status: evidence.StatusComplete})
			}
		}
	}
	for _, e := range snap.Evidence {
		steps = append(steps, observation.Step{At: e.At, Successful: true, Dimensions: map[evidence.Dimension]evidence.Status{e.Dimension: e.Status}})
		lookup[e.Dimension] = len(steps)
	}
	return observation.NewProjection(snap, lookup, nil), steps
}

func importProjection(t *testing.T, snap observation.Snapshot) overlay.Snapshot {
	t.Helper()
	p, steps := projection(snap)
	s := overlay.Snapshot{Kind: snap.Kind, Origin: "campus"}
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	usable, complete, err := observations.AppendProjection(t.Context(), &s, snap.Evidence[0].Device, steps, body)
	if err != nil || !usable || !complete {
		t.Fatalf("projection: usable=%v, complete=%v, err=%v", usable, complete, err)
	}
	return s
}

func TestRejectUnboundObservationBeforeAppend(t *testing.T) {
	t.Parallel()
	host := netip.MustParseAddr("192.0.2.1")
	at := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	e := observation.Evidence{Device: host, Dimension: "clients", At: at, Status: evidence.StatusComplete}
	ap := e
	ap.Dimension = "access_points"
	for _, tc := range []struct {
		name   string
		mutate func(*observation.Projection)
	}{
		{"invalid AP", func(p *observation.Projection) {
			p.Snapshot.APs = []observation.AccessPoint{{Evidence: ap, Name: "ap1", MAC: "01:00:00:00:00:01"}}
		}},
		{"invalid BSSID", func(p *observation.Projection) { p.Snapshot.Bindings[0].BSSID = "01:00:00:00:00:01" }},
		{"unknown version", func(p *observation.Projection) { p.Schema = "future.v2" }},
		{"other producer", func(p *observation.Projection) { p.Snapshot.Kind = observation.Fabric }},
		{"origin injection", func(*observation.Projection) {}},
		{"other device", func(p *observation.Projection) { p.Snapshot.Bindings[0].Device = netip.MustParseAddr("192.0.2.2") }},
		{"other timestamp", func(p *observation.Projection) { p.Snapshot.Bindings[0].At = at.Add(time.Second) }},
		{"fabric metadata", func(p *observation.Projection) { p.Snapshot.VTEPs = []observation.VTEP{{Evidence: e}} }},
		{"unattested coverage", func(p *observation.Projection) { p.Snapshot.Evidence[0].At = at.Add(-time.Second) }},
		{"unattested join", func(p *observation.Projection) { p.Snapshot.Bindings[0].VNIAt = at.Add(time.Hour) }},
		{"wrong newest", func(p *observation.Projection) { p.Snapshot.At = at.Add(time.Second) }},
		{"duplicate dimension", func(p *observation.Projection) { p.Snapshot.Evidence = append(p.Snapshot.Evidence, e) }},
	} {
		p, steps := projection(observation.Snapshot{Kind: observation.Wireless, Evidence: []observation.Evidence{e, ap}, At: at, Bindings: []observation.Binding{{Evidence: e, MAC: "02:00:00:00:00:01"}}})
		tc.mutate(&p)
		body, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if tc.name == "origin injection" {
			body = bytes.Replace(body, []byte(`"mac":`), []byte(`"origin":"foreign","mac":`), 1)
		}
		dst := overlay.Snapshot{Kind: overlay.Wireless, Origin: "campus"}
		if _, _, err := observations.AppendProjection(t.Context(), &dst, host, steps, body); err == nil || len(dst.Bindings)+len(dst.Evidence) != 0 || !dst.At.IsZero() {
			t.Errorf("%s: accepted or partially appended unsupported evidence", tc.name)
		}
	}
}

func TestProjectionSameInstantAcrossTimeZones(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 7, 11, 8, 13, 2, 42, time.FixedZone("lab", 8*3600))
	e := overlay.Evidence{Device: netip.MustParseAddr("192.0.2.1"), Dimension: "macs", Status: evidence.StatusComplete, At: at}
	b := observation.Binding{Evidence: e, MAC: "02:00:00:00:00:01", VNIAt: at, VRFAt: at}
	b.At = at.UTC()
	snap := observation.Snapshot{Kind: observation.Fabric, At: at.UTC(), Evidence: []observation.Evidence{e}, Bindings: []observation.Binding{b}}
	if got := importProjection(t, snap); len(got.Bindings) != 1 || !got.Bindings[0].At.Equal(at) {
		t.Fatal("lost matching instant")
	}
	snap.Bindings[0].At = at.Add(time.Nanosecond)
	p, steps := projection(snap)
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	dst := overlay.Snapshot{Kind: snap.Kind, Origin: "lab"}
	steps[0].At = at.UTC()
	if _, _, err := observations.AppendProjection(t.Context(), &dst, e.Device, steps, body); err == nil || len(dst.Bindings) != 0 {
		t.Fatal("accepted a different instant")
	}
}
