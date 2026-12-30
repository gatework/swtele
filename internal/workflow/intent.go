package workflow

import (
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/ledger"
)

// ConfigEvidence keeps configuration retrieval and interpretation independent.
// Only a witnessed backup can name a collection. No path or raw receipt escapes.
type ConfigEvidence struct {
	Batch          string             `json:"batch"`
	DeviceKey      string             `json:"device_key"`
	Port           string             `json:"port"`
	Source         string             `json:"source"`
	TimeBasis      string             `json:"time_basis,omitempty"`
	ObservedAt     time.Time          `json:"observed_at,omitzero"`
	Coverage       evidence.Status    `json:"coverage"`
	BackupCoverage evidence.Status    `json:"backup_coverage"`
	BackupAt       time.Time          `json:"backup_at,omitzero"`
	CollectionID   string             `json:"collection_id,omitempty"`
	Reused         bool               `json:"reused,omitempty"`
	Inherited      bool               `json:"inherited,omitempty"`
	Values         *swtele.PortIntent `json:"values,omitempty"`
	Gap            string             `json:"gap,omitempty"`
}

// IntentReport compares only the two named observations, never the intervening period.
type IntentReport struct {
	Status   string                   `json:"status"`
	Current  ConfigEvidence           `json:"current"`
	Compare  string                   `json:"compare,omitempty"`
	Previous *ConfigEvidence          `json:"previous,omitempty"`
	Changes  []delta.PortConfigChange `json:"changes,omitempty"`
	Gaps     []string                 `json:"gaps,omitempty"`
}

// ResultStatus distinguishes missing evidence from an unchanged port.
func (r IntentReport) ResultStatus() string {
	if len(r.Gaps) > 0 {
		return "partial"
	}
	return "ok"
}

// DriftReport explains each comparison independently, retaining known differences
// even when another field cannot be checked.
type DriftReport struct {
	Status  string                  `json:"status"`
	Current ConfigEvidence          `json:"current"`
	Runtime []ObservationRef        `json:"runtime"`
	Fields  []swtele.PortComparison `json:"fields"`
	Gaps    []string                `json:"gaps,omitempty"`
}

// ResultStatus preserves confirmed differences in an incomplete report.
func (r DriftReport) ResultStatus() string {
	if len(r.Gaps) > 0 {
		return "partial"
	}
	return "ok"
}

func (x *MeasurementIndex) configEvidence(d *swtele.Device, port string) ConfigEvidence {
	e := ConfigEvidence{Batch: x.view.Ledger.Batch, DeviceKey: swtele.ObservationKey(d.Identity), Port: swtele.InterfaceKey(port), Source: "unavailable"}
	if x.view.Ledger.ByMgmt(d.Identity.Mgmt) != x.view.Ledger.ViewOf(d) || !swtele.ValidPortName(port) {
		e.Gap = "invalid_target"
		return e
	}
	cov := x.observed.coverage(d)
	e.Coverage, e.BackupCoverage = cov.Status(swtele.DimConfig), cov.Status(swtele.DimConfigBackup)
	if b := d.Backup; b != nil && b.DeviceKey == e.DeviceKey {
		e.BackupAt = b.At.UTC()
		ref := x.Ref(d, port, swtele.DimConfigBackup)
		e.Reused = ref.Source == string(cache.SourceReused)
		if ref.Gap == "" {
			e.CollectionID = ref.CollectionID
		}
	}
	c := d.Config
	if c != nil {
		switch c.Source {
		case ledger.ConfigSourceNative, ledger.ConfigSourceExternal, ledger.ConfigSourceSnapshot, "backup":
			e.Source = c.Source
		default:
			e.Source = "unknown"
		}
		switch c.TimeBasis {
		case "observed", "observation", "file_mtime", "batch_generated":
			e.TimeBasis = c.TimeBasis
		default:
			e.TimeBasis = "unknown"
		}
		if ledger.ObservedConfig(d) {
			e.ObservedAt = c.At.UTC()
		}
		e.Inherited = e.Coverage == evidence.StatusNotRequested && d.Coverage.Status(swtele.DimConfig).Usable()
	}
	switch {
	case e.Inherited:
		e.Gap = "inherited_config"
	case e.BackupCoverage == evidence.StatusFailed && c == nil:
		e.Gap = "backup_failed"
	case c != nil && e.ObservedAt.IsZero():
		e.Gap = "config_time_unknown"
	case !e.Coverage.Complete():
		e.Gap = string(e.Coverage)
	case c == nil:
		e.Gap = "config_missing"
	default:
		p, found := c.PortIndex()[e.Port]
		switch {
		case !found:
			e.Gap = "config_port_missing"
		case p == nil:
			e.Gap = "config_port_conflict"
		default:
			v := p.Intent()
			e.Values = &v
		}
	}
	return e
}

// Intent reads one configured port. A previous occupant of the management
// address must not contribute even a partial set of configuration values.
func (v *View) Intent(d *swtele.Device, port string, before *View) IntentReport {
	x := v.Measurements()
	r := IntentReport{Current: x.configEvidence(d, port), Status: "observed"}
	if r.Current.Gap != "" {
		r.Status = "incomplete"
		r.Gaps = []string{r.Current.Gap}
	}
	if before == nil {
		return r
	}
	prior := before.Measurements()
	r.Status, r.Compare = "incomplete", before.Ledger.Batch
	old := before.Ledger.ByMgmt(d.Identity.Mgmt)
	switch {
	case old == nil:
		r.Gaps = append(r.Gaps, "previous_device_missing")
	case !d.SameObservation(old.Identity) || x.hardwareChanged(d, prior, old):
		r.Status = "target_changed"
		r.Gaps = append(r.Gaps, "device_changed")
	case !v.Ledger.At.After(before.Ledger.At) || r.Compare == r.Current.Batch:
		r.Gaps = append(r.Gaps, "batch_not_newer")
	default:
		p := prior.configEvidence(old, port)
		r.Previous = &p
		if p.Gap != "" {
			r.Gaps = append(r.Gaps, "previous_"+p.Gap)
		}
		if r.Current.Reused {
			r.Gaps = append(r.Gaps, "reused_sample")
		}
		if len(r.Gaps) == 0 {
			a, b := *old, *d
			a.Coverage, b.Coverage = prior.observed.coverage(old), x.observed.coverage(d)
			var gaps []delta.Gap
			r.Changes, gaps = delta.ComparePorts(&a, &b, port)
			for _, g := range gaps {
				_, field, _ := strings.Cut(g.Key, " ")
				reason := g.Reason
				if field != "" {
					reason = field + "_" + reason
				}
				if g.Batch == "from" {
					reason = "previous_" + reason
				}
				r.Gaps = append(r.Gaps, reason)
			}
			if len(r.Gaps) == 0 {
				r.Status = "compared"
			}
		}
	}
	return r
}

// Drift compares explicit intent and runtime facts in one publication.
func (v *View) Drift(d *swtele.Device, port string) DriftReport {
	x := v.Measurements()
	r := DriftReport{Current: x.configEvidence(d, port), Status: "not_applicable"}
	if r.Current.Gap != "" {
		r.Gaps = []string{r.Current.Gap}
	}
	i := d.Interfaces.Get(port)
	cov := x.observed.coverage(d)
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAggregates} {
		if dim == swtele.DimAggregates && (i == nil || i.Kind != swtele.KindPhysical) {
			continue
		}
		ref := x.Ref(d, port, dim)
		ref.Mgmt = ""
		r.Runtime = append(r.Runtime, ref)
		if ref.Gap != "" && cov.Complete(dim) {
			cov = cov.With(dim, evidence.StatusPartial)
		}
	}
	var p *swtele.PortConfig
	if r.Current.Values != nil {
		p = d.Config.Port(port)
	}
	r.Fields = d.ComparePort(i, p, cov, v.Manifest.ObservationSkew)
	for _, f := range r.Fields {
		switch f.State {
		case swtele.ComparisonDrift:
			r.Status = "drifted"
		case swtele.ComparisonUnknown:
			if r.Current.Gap == "" {
				r.Gaps = append(r.Gaps, f.Field+"_"+f.Reason)
			}
		case swtele.ComparisonMatch:
			if r.Status == "not_applicable" {
				r.Status = "matched"
			}
		case swtele.ComparisonNotApplicable:
		}
	}
	if len(r.Gaps) > 0 && r.Status != "drifted" {
		r.Status = "unknown"
	}
	return r
}
