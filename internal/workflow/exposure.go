package workflow

import (
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// Exposure is a possible downstream dependency. The first hop has a
// directly observed adjacency. Later hops only establish potential exposure.
type Exposure struct {
	NetworkEnd
	Depth int    `json:"depth"`
	State string `json:"state"`
}

// ImpactCandidate identifies a visible device without exporting its management address.
type ImpactCandidate struct {
	DeviceKey string `json:"device_key"`
	Site      string `json:"site,omitempty"`
}

// ExposureReport counts unique downstream devices, not affected users.
// MAC learning is scoped to the queried device or interface only.
type ExposureReport struct {
	NetworkScope

	Candidates    []ImpactCandidate  `json:"candidates,omitempty"`
	Maintenance   *MaintenanceReport `json:"maintenance,omitempty"`
	Devices       int                `json:"devices"`
	Ports         int                `json:"ports"`
	PotentialMACs *int               `json:"potential_macs,omitempty"`
	MACObservedAt time.Time          `json:"mac_observed_at,omitzero"`
	Items         []Exposure         `json:"items"`
}

// Exposure follows only role-consistent downstream dependencies. It never
// propagates an uplink failure through the core to unrelated branches.
func (v *View) Exposure(d *swtele.Device, port string, depth int) ExposureReport {
	return v.exposure(v.networkEvidence(), d, port, depth)
}

func (v *View) exposure(obs networkEvidence, d *swtele.Device, port string, depth int) ExposureReport {
	deps := v.dependencies(obs, d, port, depth, "downstream")
	r := ExposureReport{NetworkScope: deps.NetworkScope, Items: []Exposure{}}
	devices := map[string]bool{}
	ports := map[[2]string]bool{}
	for _, dep := range deps.Items {
		end := dep.To
		key := [2]string{end.DeviceKey, swtele.InterfaceKey(end.Port)}
		if ports[key] {
			continue
		}
		devices[end.DeviceKey], ports[key] = true, true
		state := "direct"
		if dep.Depth > 1 {
			state = "inferred"
		}
		r.Items = append(r.Items, Exposure{end, dep.Depth, state})
	}
	r.Devices, r.Ports = len(devices), len(ports)
	r.countMACs(v, obs, d)
	return r
}

func (r *ExposureReport) countMACs(v *View, obs networkEvidence, d *swtele.Device) {
	var w topology.Window
	if r.Port != "" {
		w = v.rootWindow(&r.NetworkScope, obs, d)
		if w.First.IsZero() {
			return
		}
	}
	if len(r.Items) > 0 {
		w = w.With(d.CollectedAt(swtele.DimNeighbors))
	}
	ref := obs.index.Ref(d, r.Port, swtele.DimMAC)
	if _, ok := w.Add(ref.ObservedAt, v.Manifest.ObservationSkew); !ok || ref.Gap != "" {
		networkGap(&r.NetworkScope, "mac_incomplete")
		return
	}
	if agg := d.Aggregate(r.Port); agg != nil {
		refAgg := obs.index.Ref(d, r.Port, swtele.DimAggregates)
		if _, ok := w.With(ref.ObservedAt).Add(refAgg.ObservedAt, v.Manifest.ObservationSkew); !ok || refAgg.Gap != "" {
			networkGap(&r.NetworkScope, "aggregates_incomplete")
			return
		}
	}
	n := localMACCount(d, r.Port)
	r.PotentialMACs, r.MACObservedAt = &n, ref.ObservedAt
}

// A physical port never inherits the learned addresses of its parent group.
func localMACCount(d *swtele.Device, port string) int {
	ports := map[string]bool{swtele.InterfaceKey(port): true}
	if agg := d.Aggregate(port); agg != nil {
		for _, m := range agg.Members {
			ports[swtele.InterfaceKey(m.Port)] = true
		}
	}
	macs := map[swtele.MAC]bool{}
	for _, e := range d.L2.MACs {
		if e.OnPort() && (port == "" || ports[swtele.InterfaceKey(e.Port)]) {
			macs[e.MAC] = true
		}
	}
	return len(macs)
}
