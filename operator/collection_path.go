package operator

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
	"github.com/gatework/swtele/vendors"
)

// PathMember identifies an original device and its last captured command time.
type PathMember struct {
	FirstObservedAt time.Time `json:"first_observed_at"`
	Evidence        []string  `json:"evidence"`
	DeviceKey       string    `json:"device_key"`
	Name            string    `json:"name"`
	Management      string    `json:"management"`
	ObservedAt      time.Time `json:"observed_at"`
}

// CollectionPath is a path traced from the attested members of one collection.
type CollectionPath struct {
	Members      []PathMember             `json:"members"`
	Status       string                   `json:"status"`
	CollectionID string                   `json:"collection_id"`
	Trace        path.Result              `json:"trace"`
	Evidence     []string                 `json:"evidence"`
	Issues       []evidence.CollectionGap `json:"issues"`
}

// TraceCollection replays a fixed SWTele collection using its original device identities.
func TraceCollection(ctx context.Context, dbPath, collectionID, source, destination, srcVRF, dstVRF string, selector device.Selector) (CollectionPath, error) {
	result := CollectionPath{Status: "partial", CollectionID: collectionID, Evidence: []string{}, Issues: []evidence.CollectionGap{}}
	members, err := environment.CollectionMembers(ctx, dbPath, "swtele", collectionID, selector)
	if errors.Is(err, environment.ErrReplayUnavailable) {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "private_evidence_unavailable"})
		return result, nil
	}
	if err != nil {
		return result, err
	}
	var devs []*swtele.Device
	var latest time.Time
	for _, m := range members {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		result.Members = append(result.Members, PathMember{DeviceKey: m.Receipt.DeviceKey(), Name: m.Device.Name, Management: m.Device.Mgmt.String(), Evidence: []string{}})
		if m.Receipt.Failure != "" || m.Capture.Empty() {
			result.Issues = append(result.Issues, evidence.CollectionGap{Code: "member_incomplete", DeviceKey: m.Receipt.DeviceKey()})
		}
		if m.Capture.Empty() {
			continue
		}
		d, err := vendors.Decode(ctx, m.Device, m.Capture, vendors.Options{})
		if err != nil {
			result.Issues = append(result.Issues, evidence.CollectionGap{Code: "member_decode_failed", DeviceKey: m.Receipt.DeviceKey()})
			continue
		}
		p := &result.Members[len(result.Members)-1]
		p.Name = d.Name()
		p.captureTimes(collectionID, m, cmp.Or(d.DetectedPlatform, d.Identity.Platform))
		result.Evidence = append(result.Evidence, p.Evidence...)
		if p.FirstObservedAt.IsZero() {
			result.Issues = append(result.Issues, evidence.CollectionGap{Code: "path_evidence_time_unavailable", DeviceKey: p.DeviceKey})
		}
		devs = append(devs, d)
		if p.ObservedAt.After(latest) {
			latest = p.ObservedAt
		}
	}
	if len(devs) == 0 {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "no_decoded_devices"})
		return result, nil
	}
	l := ledger.New(collectionID, latest, devs)
	g := topology.Build(l)
	options := locate.Options{MaxSkew: 30 * time.Minute, VRF: srcVRF}
	x := locate.New(l, g, options)
	a := x.Locate(source)
	a.RoutingVRF = srcVRF
	options.VRF = dstVRF
	b := locate.New(l, g, options).Locate(destination)
	b.RoutingVRF = dstVRF
	result.Trace = path.New(l, g, x).TraceLocations(a, b)
	if result.Trace.ResultStatus() != "ok" {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "forwarding_unconfirmed"})
	}
	if len(result.Issues) == 0 {
		result.Status = "ok"
	}
	return result, ctx.Err()
}

// Only forwarding, attachment and identity witnesses enter a cross-domain time window.
func (p *PathMember) captureTimes(collection string, m environment.Member, platform string) {
	commands := vendors.DecoderCommandsFor(platform, []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimARP, swtele.DimMAC, swtele.DimAddresses, swtele.DimForwarding, swtele.DimSTP})
	missing := false
	for i, o := range m.Capture.Outputs {
		if !o.OK() || !slices.Contains(commands, o.Command) {
			continue
		}
		p.Evidence = append(p.Evidence, environment.ObservationID(collection, p.DeviceKey, i))
		if o.RecordedAt.IsZero() {
			missing = true
			continue
		}
		if p.FirstObservedAt.IsZero() || o.RecordedAt.Before(p.FirstObservedAt) {
			p.FirstObservedAt = o.RecordedAt
		}
		if o.RecordedAt.After(p.ObservedAt) {
			p.ObservedAt = o.RecordedAt
		}
	}
	if missing {
		p.FirstObservedAt = time.Time{}
	}
}
