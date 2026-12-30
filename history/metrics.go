package history

import (
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

// ObservedMetrics restricts a verified snapshot to the acquisition that published
// it. A full offline snapshot needs no filtering. The returned view borrows the
// read-only port and timestamp maps, leaving the caller's snapshot intact.
func ObservedMetrics(m ledger.Manifest, s metrics.Snapshot) metrics.Snapshot {
	if m.Refreshed == nil && m.SourceHosts == nil && len(m.Failed)+len(m.Unsupported)+len(m.Receipts) == 0 {
		return s
	}
	round := m.Round()
	size := len(s.Devices)
	if m.Refreshed != nil {
		size = min(size, len(m.Refreshed.Hosts))
	}
	measured := make(map[string]metrics.Device, size)
	for host, d := range s.Devices {
		if round.HostGap(host) != "" {
			continue
		}
		d.Coverage = round.SampleCoverage(host, d.DeviceKey, d.Coverage)
		measured[host] = d
	}
	s.Devices = measured
	return s
}
