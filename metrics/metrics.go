// Package metrics keeps a small per-batch snapshot of the numbers that
// trend over time: port counters, load and receive power, and device CPU,
// memory and temperature. Trends read these snapshots instead of whole
// ledger batches.
package metrics

import (
	"math"
	"time"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

// Schema versions the snapshot file.
const Schema = 4

// Port is one port's numbers.
type Port struct {
	CRC         swtele.Opt[uint64]  `json:"crc,omitzero"`
	InErrors    swtele.Opt[uint64]  `json:"in_errors,omitzero"`
	OutDiscards swtele.Opt[uint64]  `json:"out_discards,omitzero"`
	Util        swtele.Opt[float64] `json:"util_percent,omitzero"`
	// Rx is the weakest lane's receive power in dBm, on up ports with DOM.
	Rx swtele.Opt[float64] `json:"rx_dbm,omitzero"`
}

// Device is one device's numbers.
type Device struct {
	DeviceKey string                           `json:"device_key,omitempty"`
	ID        string                           `json:"id,omitempty"`
	Name      string                           `json:"name"`
	Collected map[evidence.Dimension]time.Time `json:"collected"`
	CPU       swtele.Opt[float64]              `json:"cpu,omitzero"`
	Memory    swtele.Opt[float64]              `json:"memory,omitzero"`
	Temp      swtele.Opt[float64]              `json:"temperature,omitzero"`
	Ports     map[string]Port                  `json:"ports,omitempty"`
}

// Snapshot is the metrics of one batch, keyed by management address.
type Snapshot struct {
	Schema  int               `json:"schema"`
	Batch   string            `json:"batch"`
	At      time.Time         `json:"at"`
	Devices map[string]Device `json:"devices"`
}

// From derives the snapshot of a batch.
func From(batch string, at time.Time, devs []*swtele.Device) Snapshot {
	s := Snapshot{Schema: Schema, Batch: batch, At: at.UTC(), Devices: make(map[string]Device, len(devs))}
	for _, d := range devs {
		m := Device{DeviceKey: swtele.ObservationKey(d.Identity), ID: d.Identity.Normalize().ID, Name: d.Name(), Collected: map[evidence.Dimension]time.Time{}, Ports: map[string]Port{}}
		for _, dim := range []evidence.Dimension{swtele.DimCounters, swtele.DimRates, swtele.DimOptics, swtele.DimCPU, swtele.DimMemory, swtele.DimEnvironment} {
			if sample := d.CollectedAt(dim); !sample.IsZero() {
				m.Collected[dim] = sample.UTC()
			}
		}
		m.CPU = opt(query.CPU(d))
		m.Memory = opt(query.Memory(d))
		m.Temp = opt(query.Temperature(d))
		for _, i := range d.Interfaces.All() {
			if i.Kind != swtele.KindPhysical && i.Kind != swtele.KindAggregate {
				continue
			}
			c := i.Counters
			p := Port{CRC: c.CRC, InErrors: c.In.Errors, OutDiscards: c.Out.Discards, Util: i.Utilization(d.Config.Port(i.Name)).Peak()}
			if x := i.Optics; x != nil && i.Up() && x.DOM == swtele.DOMSupported {
				p.Rx = weakest(x)
			}
			m.Ports[i.Name] = p
		}
		s.Devices[d.Identity.Mgmt.String()] = m
	}
	return s
}

func opt(v float64, ok bool) swtele.Opt[float64] {
	if !ok {
		return swtele.Opt[float64]{}
	}
	return swtele.Some(v)
}

func weakest(x *swtele.Transceiver) swtele.Opt[float64] {
	lo, ok := math.Inf(1), false
	for _, l := range x.Lanes {
		if v, has := l.RxPower.Value.Get(); has && v < lo {
			lo, ok = v, true
		}
	}
	if !ok {
		return swtele.Opt[float64]{}
	}
	return swtele.Some(lo)
}
