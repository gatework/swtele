package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/ledger"
)

// DoctorReport checks publication coverage independently of watch activity.
// A recent publication need not contain a recent interface observation.
type DoctorReport struct {
	Environment string             `json:"environment"`
	CheckedAt   time.Time          `json:"checked_at"`
	Mode        string             `json:"alert_mode"`
	Inventory   int                `json:"inventory"`
	Unsupported int                `json:"unsupported"`
	Ledger      LedgerHealth       `json:"ledger"`
	Alerts      sqlite.AlertHealth `json:"alerts"`
}

// LedgerHealth counts devices by evidence eligibility in the latest round.
// Inventory checks do not count replacement hardware as the enrolled device.
type LedgerHealth struct {
	Batch         string    `json:"batch,omitempty"`
	PublishedAt   time.Time `json:"published_at,omitzero"`
	Devices       int       `json:"devices"`
	Missing       int       `json:"missing_members"`
	Changed       int       `json:"identity_changes"`
	Unobserved    int       `json:"unobserved"`
	InterfaceGaps int       `json:"interface_gaps"`
	Stale         int       `json:"stale_interfaces"`
	InvalidTime   int       `json:"invalid_interface_times"`
	Fresh         int       `json:"fresh_interfaces"`
	Oldest        time.Time `json:"oldest_interface_sample,omitzero"`
	Newest        time.Time `json:"newest_interface_sample,omitzero"`
	MaxAge        string    `json:"max_age"`
}

// Doctor reads existing evidence without syncing inventory, updating a
// projection or claiming any deliveries. Zero days skips archive accounting.
func (r *Resources) Doctor(ctx context.Context, now time.Time, age time.Duration, days int) (DoctorReport, error) {
	report := DoctorReport{
		Environment: r.EnvironmentName(), CheckedAt: now.UTC(),
		Mode: cmp.Or(r.Config.Alerts.Mode, "shadow"), Inventory: r.Inventory.Len(),
	}
	if age == 0 && r.Environment != nil {
		age = r.Environment.RuntimeTTL
	}
	age = cmp.Or(age, nboot.DefaultRuntimeTTL)
	report.Ledger.MaxAge = age.String()
	l, m, err := r.App.Ledgers.Load(ctx, "")
	if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
		return DoctorReport{}, fmt.Errorf("检查最新台账：%w", err)
	}
	if err == nil {
		report.Ledger.observe(l, m.Round(), now, age)
	}
	for _, member := range r.Inventory.All() {
		if !SupportsTelemetry(member) {
			report.Unsupported++
			continue
		}
		report.Ledger.match(l, member)
	}

	var cutoff time.Time
	var retained []string
	if days > 0 {
		cutoff = report.CheckedAt.AddDate(0, 0, -days)
		retained, err = r.App.Ledgers.BatchesContext(ctx)
		if err != nil {
			return DoctorReport{}, fmt.Errorf("核对台账引用：%w", err)
		}
	}
	report.Alerts, err = sqlite.InspectAlerts(ctx, r.database(), now, cutoff, retained)
	if err != nil {
		return DoctorReport{}, fmt.Errorf("检查通知与存储：%w", err)
	}
	if days > 0 {
		latest, err := r.App.Ledgers.Latest(ctx)
		if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
			return DoctorReport{}, fmt.Errorf("核对台账更新：%w", err)
		}
		if latest != report.Ledger.Batch {
			return DoctorReport{}, fmt.Errorf("自检期间台账已更新，请重试：%w", sqlite.ErrGenerationChanged)
		}
	}
	return report, nil
}

func (h *LedgerHealth) match(l *ledger.Ledger, member device.Device) {
	if l == nil || l.ByMgmt(member.Mgmt) == nil {
		h.Missing++
		return
	}
	if !l.ByMgmt(member.Mgmt).SameObservation(member) {
		h.Changed++
	}
}

func (h *LedgerHealth) observe(l *ledger.Ledger, round ledger.Round, now time.Time, age time.Duration) {
	h.Batch, h.PublishedAt = l.Batch, l.At.UTC()
	for _, d := range l.Devices() {
		h.Devices++
		if round.HostGap(d.Identity.Mgmt.String()) != "" {
			h.Unobserved++
		}
		if !round.Status(d, swtele.DimInterfaces).Complete() {
			h.InterfaceGaps++
			continue
		}
		at := d.CollectedAt(swtele.DimInterfaces).UTC()
		if at.IsZero() || at.After(now) {
			h.InvalidTime++
			continue
		}
		if h.Oldest.IsZero() || at.Before(h.Oldest) {
			h.Oldest = at
		}
		if at.After(h.Newest) {
			h.Newest = at
		}
		if now.Sub(at) > age {
			h.Stale++
		} else {
			h.Fresh++
		}
	}
}
