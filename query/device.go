package query

import (
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// DeviceRow is one device with its health score and finding count, which
// the caller computes with the risk catalog.
type DeviceRow struct {
	Device           *swtele.Device
	Score            int
	Findings         int
	Uplinks          int // Distinct logical attachments to a higher layer.
	UpstreamPeers    int
	ConfirmedLinks   int
	UnknownDirection int
}

// DeviceRows wraps devs; scores are filled by the caller.
func (c Context) DeviceRows(devs []*swtele.Device) []DeviceRow {
	out := make([]DeviceRow, 0, len(devs))
	for _, d := range devs {
		d = c.Ledger.ViewOf(d)
		r := DeviceRow{Device: d, Score: -1}
		ports, peers := map[string]bool{}, map[*swtele.Device]bool{}
		for _, l := range c.Graph.LinksOf(d) {
			if !l.ConfirmedWith() || l.A.Ambiguous || l.B.Ambiguous {
				continue
			}
			r.ConfirmedLinks++
			switch topology.CompareTier(d, l.B.Device) {
			case -1:
				name := l.A.Port
				if i := d.Interfaces.Get(name); i != nil && i.Aggregate != "" {
					name = i.Aggregate
				}
				ports[swtele.InterfaceKey(name)] = true
				peers[l.B.Device] = true
			case 0:
				r.UnknownDirection++
			}
		}
		r.Uplinks, r.UpstreamPeers = len(ports), len(peers)
		out = append(out, r)
	}
	return out
}

// Device is a device predicate.
type Device = func(DeviceRow) bool

func contains(field, v string) bool {
	return strings.Contains(strings.ToLower(field), strings.ToLower(v))
}

// Platform matches a platform substring or an equivalent platform name.
func Platform(v string) Device {
	key := swtele.PlatformKey(v)
	return func(r DeviceRow) bool {
		platform := r.Device.Identity.Platform
		return contains(platform, v) || swtele.PlatformKey(platform) == key
	}
}

// Model matches the model by substring.
func Model(v string) Device {
	return func(r DeviceRow) bool { return contains(r.Device.System.Model, v) }
}

// Version matches the software version by substring.
func Version(v string) Device {
	return func(r DeviceRow) bool { return contains(r.Device.RunningVersion(), v) }
}

// CPU returns the highest measurable CPU load of d.
func CPU(d *swtele.Device) (float64, bool) {
	best, ok := 0.0, false
	for _, c := range d.System.CPU {
		v, has := c.Utilization()
		if has && (!ok || v > best) {
			best, ok = v, true
		}
	}
	return best, ok
}

// Memory returns the highest memory utilization of d.
func Memory(d *swtele.Device) (float64, bool) {
	best, ok := 0.0, false
	for _, m := range d.System.Memory {
		if v, has := m.UsedPercent(); has && (!ok || v > best) {
			best, ok = v, true
		}
	}
	return best, ok
}

// Temperature returns the hottest sensor of d.
func Temperature(d *swtele.Device) (float64, bool) {
	best, ok := 0.0, false
	for _, s := range d.System.Sensors {
		if v, has := s.Value.Get(); has && (!ok || v > best) {
			best, ok = v, true
		}
	}
	return best, ok
}

// CPUAbove matches devices with a CPU at or above pct.
func CPUAbove(pct float64) Device {
	return func(r DeviceRow) bool { v, ok := CPU(r.Device); return ok && v >= pct }
}

// MemAbove matches devices with memory at or above pct.
func MemAbove(pct float64) Device {
	return func(r DeviceRow) bool { v, ok := Memory(r.Device); return ok && v >= pct }
}

// TempAlarm matches devices with a sensor at its warning or alarm limit.
func TempAlarm() Device {
	return func(r DeviceRow) bool {
		for _, s := range r.Device.System.Sensors {
			v, ok := s.Value.Get()
			if !ok {
				continue
			}
			if s.Warning.OK && v >= s.Warning.V || s.Alarm.OK && v >= s.Alarm.V {
				return true
			}
		}
		return false
	}
}

// FanPSUFault matches devices with a failed fan or power supply.
func FanPSUFault() Device {
	return func(r DeviceRow) bool {
		for _, c := range append(append([]swtele.Component{}, r.Device.System.Fans...), r.Device.System.PSUs...) {
			if ok, known := c.OK.Get(); known && !ok {
				return true
			}
		}
		return false
	}
}

// ScoreBelow matches devices scoring under n.
func ScoreBelow(n int) Device { return func(r DeviceRow) bool { return r.Score >= 0 && r.Score < n } }

// IRFNoMAD matches multi-member IRF fabrics without multi-active
// detection.
func IRFNoMAD() Device {
	return func(r DeviceRow) bool {
		s := r.Device.Stack
		return s != nil && s.Kind == swtele.StackIRF && len(s.Members) > 1 && s.MAD != nil && !s.MAD.Enabled()
	}
}

// IRFSplit matches IRF fabrics with fewer members than configured.
func IRFSplit() Device {
	return func(r DeviceRow) bool {
		s, c := r.Device.Stack, r.Device.Config
		return s != nil && c != nil && len(c.IRFPriority) > len(s.Members)
	}
}

// BackupTime returns the verified native backup time or the imported configuration time.
// Some platforms provide raw backups without an intent decoder.
func BackupTime(d *swtele.Device) time.Time {
	if b := d.Backup; b != nil && d.Coverage.Complete(swtele.DimConfigBackup) {
		return b.At
	}
	if d.Config != nil {
		return d.Config.At
	}
	return time.Time{}
}

// StaleConfig matches devices whose configuration backup is older than
// age at the observation, or missing.
func StaleConfig(age time.Duration) Device {
	return func(r DeviceRow) bool {
		at := BackupTime(r.Device)
		return at.IsZero() || r.Device.Observed.Sub(at) > age
	}
}

// Incomplete matches devices with a dimension not observed completely.
func Incomplete() Device {
	return func(r DeviceRow) bool {
		for _, dim := range r.Device.Coverage.Dimensions() {
			if !r.Device.Coverage.Status(dim).Complete() && r.Device.Coverage.Status(dim) != "not_requested" {
				return true
			}
		}
		return false
	}
}

// SingleUplink matches one observed logical upstream connection.
func SingleUplink() Device { return func(r DeviceRow) bool { return r.Uplinks == 1 } }
