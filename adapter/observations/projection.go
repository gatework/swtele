package observations

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/gatework/netparse/observation"
	"github.com/gatework/swtele/overlay"
)

var errInvalidProjection = errors.New("observations: invalid projection or provenance")

// AppendProjection validates the complete single-device exchange before
// appending any local facts. The configured origin is always supplied locally.
func AppendProjection(dst *overlay.Snapshot, host netip.Addr, steps []observation.Step, body []byte) (usable, complete bool, err error) {
	var p observation.Projection
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if !json.Valid(body) || dec.Decode(&p) != nil || p.Snapshot.Kind != dst.Kind || dst.Origin == "" || p.Validate(host, steps) != nil {
		return false, false, errInvalidProjection
	}
	usable, complete = appendFacts(dst, p)
	return usable, complete, nil
}

func appendFacts(dst *overlay.Snapshot, p observation.Projection) (usable, complete bool) {
	s := p.Snapshot
	for _, e := range s.Evidence {
		usable = usable || e.Status.Usable()
	}

	scope := func(v observation.Scope) overlay.Scope {
		return overlay.Scope{Origin: dst.Origin, VLAN: v.VLAN, VNI: v.VNI, VRF: v.VRF}
	}
	if s.At.After(dst.At) {
		dst.At = s.At
	}
	dst.Evidence = append(dst.Evidence, s.Evidence...)
	for _, b := range s.Bindings {
		dst.Bindings = append(dst.Bindings, overlay.Binding{
			Scope: scope(b.Scope), Evidence: b.Evidence, VNIAt: b.VNIAt, VRFAt: b.VRFAt,
			MAC: b.MAC, IP: b.IP, Port: b.Port, Remote: b.Remote, Local: b.Local, Producer: b.Producer,
			Flags: b.Flags, Sequence: b.Sequence, AP: b.AP, SSID: b.SSID, BSSID: b.BSSID, Radio: b.Radio,
		})
	}
	for _, v := range s.Segments {
		dst.Segments = append(dst.Segments, overlay.Segment{Scope: scope(v.Scope), Evidence: v.Evidence, Layer: v.Layer, State: v.State})
	}
	dst.VTEPs = append(dst.VTEPs, s.VTEPs...)
	dst.Peers = append(dst.Peers, s.Peers...)
	dst.APs = append(dst.APs, s.APs...)
	return usable, usable && p.Complete
}
