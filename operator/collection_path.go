package operator

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
	"github.com/gatework/swtele/vendors"
)

// PathMember identifies an original device and its last captured command time.
type PathMember = evidence.ObservedDevice

// CollectionPath is a path traced from the attested members of one collection.
type CollectionPath struct {
	Members      []PathMember             `json:"members"`
	Status       string                   `json:"status"`
	CollectionID string                   `json:"collection_id"`
	Trace        path.Result              `json:"trace"`
	Evidence     []string                 `json:"evidence"`
	Issues       []evidence.CollectionGap `json:"issues"`
}

// TraceCollectionRequest identifies the stored collection, endpoint pair and optional routing scopes.
// An empty Selector includes all attested members of the collection.
type TraceCollectionRequest struct {
	DBPath       string
	CollectionID string
	Source       string
	Destination  string
	SrcVRF       string
	DstVRF       string
	Selector     device.Selector
}

// TraceCollection replays a fixed SWTele collection using its original device identities.
func TraceCollection(ctx context.Context, req TraceCollectionRequest) (CollectionPath, error) {
	replay, err := readLedger(ctx, req.DBPath, req.CollectionID, req.Selector, false)
	l := replay.ledger
	result := CollectionPath{
		Status: "partial", CollectionID: req.CollectionID, Members: replay.members, Evidence: replay.evidence, Issues: replay.issues,
	}
	if err != nil || l == nil {
		return result, err
	}
	g := topology.Build(l)
	options := locate.Options{MaxSkew: 30 * time.Minute, VRF: req.SrcVRF}
	x := locate.New(l, g, options)
	a := x.Locate(req.Source)
	a.RoutingVRF = req.SrcVRF
	options.VRF = req.DstVRF
	b := locate.New(l, g, options).Locate(req.Destination)
	b.RoutingVRF = req.DstVRF
	result.Trace = path.New(l, g, x).TraceLocations(a, b)
	if result.Trace.ResultStatus() != "ok" {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "forwarding_unconfirmed"})
	}
	if len(result.Issues) == 0 {
		result.Status = "ok"
	}
	return result, ctx.Err()
}

// LocateCollectionRequest identifies a single endpoint in one stored collection.
type LocateCollectionRequest struct {
	DBPath        string
	CollectionID  string
	Target        string
	VLAN          int
	InspectAccess bool
	VRF           string
	Selector      device.Selector
}

// CollectionLocation returns the placement and the evidence used to establish it.
type CollectionLocation struct {
	// Private joins are for the composite endpoint workflow only.
	AccessChecked    bool                         `json:"-"`
	AccessFDB        string                       `json:"-"`
	AccessNeighbor   string                       `json:"-"`
	AccessDeviceID   string                       `json:"-"`
	GatewayVirtual   map[string]map[string]string `json:"-"`
	GatewayAddresses map[string][]string          `json:"-"`
	AccessPort       PortObservation              `json:"-"`
	Uplinks          []PortObservation            `json:"-"`
	AccessGaps       []string                     `json:"-"`
	Members          []PathMember                 `json:"members"`
	Status           string                       `json:"status"`
	CollectionID     string                       `json:"collection_id"`
	Location         locate.Location              `json:"location"`
	Evidence         []string                     `json:"evidence"`
	Issues           []evidence.CollectionGap     `json:"issues"`
}

// LocateCollection uses only the original selected devices of a single stored collection.
// Failures and competing locations remain explicit, even when other members have evidence.
func LocateCollection(ctx context.Context, req LocateCollectionRequest) (CollectionLocation, error) {
	replay, err := readLedger(ctx, req.DBPath, req.CollectionID, req.Selector, req.InspectAccess)
	l := replay.ledger
	out := CollectionLocation{AccessChecked: req.InspectAccess, Status: "partial", CollectionID: req.CollectionID, Members: replay.members, Evidence: replay.evidence, Issues: replay.issues}
	if err != nil || l == nil {
		return out, err
	}
	graph := topology.Build(l)
	options := locate.Options{MaxSkew: 30 * time.Minute, VRF: req.VRF, VLAN: req.VLAN}
	if req.InspectAccess {
		options.MaxSkew = accessWindow
	}
	x := locate.New(l, graph, options)
	out.Location = x.Locate(req.Target)
	out.Location.RoutingVRF = req.VRF
	if req.InspectAccess {
		out.inspectAccess(replay, graph)
	}
	if out.Location.Confidence == locate.Ambiguous {
		out.Issues = append(out.Issues, evidence.CollectionGap{Code: "endpoint_ambiguous"})
	} else if _, ok := out.Location.Attachment(); !ok {
		out.Issues = append(out.Issues, evidence.CollectionGap{Code: "endpoint_unconfirmed"})
	}
	if len(out.Issues) == 0 {
		out.Status = "ok"
	}
	return out, ctx.Err()
}

type collectionReplay struct {
	ledger    *ledger.Ledger
	witnesses map[string]map[evidence.Dimension]PathMember
	members   []PathMember
	evidence  []string
	issues    []evidence.CollectionGap
}

func readLedger(ctx context.Context, database, id string, selector device.Selector, inspect bool) (collectionReplay, error) {
	result := collectionReplay{members: []PathMember{}, evidence: []string{}, issues: []evidence.CollectionGap{}}
	members, err := environment.CollectionMembers(
		ctx,
		database,
		"swtele",
		id,
		selector,
	)
	if errors.Is(err, environment.ErrReplayUnavailable) {
		result.issues = append(result.issues, evidence.CollectionGap{Code: "private_evidence_unavailable"})
		return result, nil
	}
	if err != nil {
		return result, err
	}
	devs := make([]*swtele.Device, 0, len(members))
	var latest time.Time
	for _, m := range members {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		result.members = append(result.members, PathMember{DeviceKey: m.Receipt.DeviceKey(), Name: m.Device.Name, Management: m.Device.Mgmt.String(), Evidence: []string{}})
		if m.Receipt.Failure != "" || m.Capture.Empty() {
			result.issues = append(result.issues, evidence.CollectionGap{Code: "member_incomplete", DeviceKey: m.Receipt.DeviceKey()})
		}
		if m.Capture.Empty() {
			continue
		}
		d, err := vendors.Decode(ctx, m.Device, m.Capture, vendors.Options{})
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if err != nil {
			result.issues = append(result.issues, evidence.CollectionGap{Code: "member_decode_failed", DeviceKey: m.Receipt.DeviceKey()})
			continue
		}
		p := &result.members[len(result.members)-1]
		*p = m.Observations(id, pathCommands(cmp.Or(d.DetectedPlatform, d.Identity.Platform)))
		p.Name = d.Name()
		result.evidence = append(result.evidence, p.Evidence...)
		if p.FirstObservedAt.IsZero() {
			result.issues = append(result.issues, evidence.CollectionGap{Code: "path_evidence_time_unavailable", DeviceKey: p.DeviceKey})
		}
		devs = append(devs, d)
		if p.ObservedAt.After(latest) {
			latest = p.ObservedAt
		}
	}
	if len(devs) == 0 {
		result.issues = append(result.issues, evidence.CollectionGap{Code: "no_decoded_devices"})
		return result, ctx.Err()
	}
	result.ledger = ledger.New(id, latest, devs)
	if inspect {
		result.witnesses = accessWitnesses(id, members)
	}
	return result, ctx.Err()
}

// Only forwarding, attachment and identity witnesses enter a cross-domain time window.
func pathCommands(platform string) []string {
	return vendors.DecoderCommandsFor(platform, []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimARP, swtele.DimMAC, swtele.DimAddresses, swtele.DimForwarding, swtele.DimSTP})
}
