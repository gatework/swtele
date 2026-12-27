// Package capacity summarizes the port capacity of devices: how many
// ports are in use, which have been idle long enough to reclaim, and
// which run hot.
package capacity

import (
	"cmp"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// Options tune the summary.
type Options struct {
	// IdleDays is how long a down port must have been down to count as
	// idle (default 30).
	IdleDays int
	// HotPercent is the utilization of a hot port (default 70).
	HotPercent float64
}

// Idle is a port that can be reclaimed.
type Idle struct {
	Port string `json:"port"`
	Desc string `json:"description,omitempty"`
	// Since is how long the port has been down; zero when it never came up.
	Since time.Duration `json:"since,omitempty"`
	Never bool          `json:"never_up,omitempty"`
}

// Hot is a port running above the threshold.
type Hot struct {
	Port    string  `json:"port"`
	Desc    string  `json:"description,omitempty"`
	Percent float64 `json:"percent"`
	Speed   uint64  `json:"speed_bps"`
}

// Summary is the capacity of one device.
type Summary struct {
	Device   string `json:"device"`
	Mgmt     string `json:"mgmt"`
	Physical int    `json:"physical"`
	Up       int    `json:"up"`
	Down     int    `json:"down"`
	// Spare is the subset of down ports eligible for reuse before applying IdleDays.
	Spare    int `json:"spare"`
	Disabled int `json:"disabled"`
	// Other includes standby, testing and ports with no operational state.
	Other int    `json:"other,omitempty"`
	Idle  []Idle `json:"idle,omitempty"`
	Hot   []Hot  `json:"hot,omitempty"`
}

// Device summarizes d.
func Device(d *swtele.Device, o Options) Summary {
	if o.IdleDays <= 0 {
		o.IdleDays = 30
	}
	if o.HotPercent <= 0 {
		o.HotPercent = 70
	}
	// Compare whole days instead of overflowing a time.Duration for large
	// values passed directly through the library API.
	available := func(dim evidence.Dimension) bool {
		s := d.Coverage.Status(dim)
		return s.Complete() || s == evidence.StatusNotRequested
	}
	measured := available(swtele.DimInterfaces) && available(swtele.DimRates)
	downtime := available(swtele.DimFlap)
	s := Summary{Device: d.Name(), Mgmt: d.Identity.Mgmt.String()}
	for _, i := range d.Interfaces.All() {
		if i.Kind != swtele.KindPhysical {
			continue
		}
		s.Physical++
		cfg := d.Config.Port(i.Name)
		switch {
		case i.Disabled(cfg):
			s.Disabled++ // shut down on purpose: not a port to reclaim
		case i.Up():
			s.Up++
			if load := i.Utilization(cfg).Peak(); measured && load.OK && load.V >= o.HotPercent {
				s.Hot = append(s.Hot, Hot{Port: i.Name, Desc: i.Desc, Percent: load.V, Speed: i.Speed.V})
			}
		case i.Oper == swtele.StateDown:
			s.Down++
			if !d.SparePort(i, cfg) {
				continue
			}
			s.Spare++
			if since, never, ok := i.DownFor(cfg, d.CollectedAt(swtele.DimFlap)); downtime && ok && (never || int(since/(24*time.Hour)) >= o.IdleDays) {
				s.Idle = append(s.Idle, Idle{Port: i.Name, Desc: i.Desc, Since: since, Never: never})
			}
		default:
			s.Other++
		}
	}
	slices.SortFunc(s.Hot, func(a, b Hot) int { return cmp.Or(cmp.Compare(b.Percent, a.Percent), cmp.Compare(a.Port, b.Port)) })
	return s
}
