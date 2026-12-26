package cli

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/lifecycle"
	"github.com/gatework/netops/report"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

type softwareDetail struct {
	DeviceID      string            `json:"device_id"`
	Device        string            `json:"device"`
	Mgmt          netip.Addr        `json:"mgmt"`
	Platform      string            `json:"platform"`
	Model         string            `json:"model,omitempty"`
	Version       string            `json:"version,omitempty"`
	UptimeSeconds swtele.Opt[int64] `json:"uptime_seconds"`
	ObservedAt    time.Time         `json:"observed_at,omitzero"`
	Coverage      evidence.Status   `json:"coverage"`
	Compliance    lifecycle.Status  `json:"compliance,omitempty"`
}

// Version attempts supersede inherited device values only when the batch queried this dimension.
func (s *session) queryGaps(sel selection, sp *refreshSpec) []cache.Freshness {
	gaps := s.missingDevices(sel)
	if sp == nil || !slices.Equal(sp.dims, []evidence.Dimension{swtele.DimVersion}) {
		return gaps
	}
	failed := failedVersionReceipts(s.v.Manifest)
	for i, g := range gaps {
		if rc, ok := failed[g.Device.Mgmt.String()]; ok && matchesVersionReceipt(rc, g.Device) {
			rc.Device = g.Device
			gaps[i].Receipt, gaps[i].Failure = &rc, rc.Failure
		}
	}
	s.devs = slices.DeleteFunc(s.devs, func(d *swtele.Device) bool {
		rc, ok := failed[d.Identity.Mgmt.String()]
		if !ok || !matchesVersionReceipt(rc, d.Identity) {
			return false
		}
		rc.Device = d.Identity
		gaps = append(gaps, cache.Freshness{Device: rc.Device, Receipt: &rc, Failure: rc.Failure})
		return true
	})
	return gaps
}

// Older manifests identify a failed host by management address only.
func matchesVersionReceipt(rc cache.Receipt, id device.Device) bool {
	return !rc.Device.Mgmt.IsValid() || rc.DeviceKey() == swtele.ObservationKey(id)
}

func failedVersionReceipts(m ledger.Manifest) map[string]cache.Receipt {
	if r := m.Refreshed; r != nil && len(r.Dims) > 0 && !slices.Contains(r.Dims, swtele.DimVersion) {
		return nil
	}
	gaps := make(map[string]cache.Receipt)
	for _, host := range m.Failed {
		gaps[host] = cache.Receipt{Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}
	}
	for _, host := range m.Unsupported {
		gaps[host] = cache.Receipt{Source: cache.SourceUnavailable, Failure: failure.CodeUnsupported}
	}
	for _, rc := range m.Receipts {
		host := rc.Device.Mgmt.String()
		if len(rc.Dimensions) == 0 {
			if rc.Failure != "" {
				gaps[host] = rc
			}
			continue
		}
		delete(gaps, host)
		for _, dr := range rc.Dimensions {
			if dr.Dimension == swtele.DimVersion && !dr.Status.Usable() {
				rc.Dimensions = []cache.DimensionReceipt{dr}
				gaps[host] = rc
			}
		}
	}
	return gaps
}

func versionGap(r cache.Freshness, offline bool) (evidence.Status, time.Time) {
	if r.Failure == failure.CodeUnsupported {
		return evidence.StatusUnsupported, time.Time{}
	}
	cacheMiss := offline && r.Attempt == nil && (r.Failure == "" || r.Failure == failure.CodeIncomplete)
	if r.Receipt != nil {
		for _, dr := range r.Receipt.Dimensions {
			if dr.Dimension != swtele.DimVersion || dr.Status.Usable() || dr.Status == "" {
				continue
			}
			if cacheMiss && dr.Source == cache.SourceUnavailable && dr.ObservedAt.IsZero() && !slices.ContainsFunc(dr.Commands, recordedCommand) {
				return evidence.StatusNotRequested, time.Time{}
			}
			return dr.Status, dr.ObservedAt
		}
	}
	if cacheMiss {
		return evidence.StatusNotRequested, time.Time{}
	}
	return evidence.StatusFailed, time.Time{}
}

func recordedCommand(c cache.CommandReceipt) bool {
	return !c.ObservedAt.IsZero() || c.Digest != "" || (c.Failure != "" && c.Failure != failure.CodeIncomplete)
}

func uptimeText(d time.Duration) string {
	seconds := int64(d / time.Second)
	clock := fmt.Sprintf("%02d:%02d:%02d", seconds/3600%24, seconds/60%60, seconds%60)
	if days := seconds / 86400; days > 0 {
		return fmt.Sprintf("%d 天 %s", days, clock)
	}
	return clock
}

func compareUptime(a, b string) int {
	parts := func(s string) (int, string) {
		days, clock, ok := strings.Cut(s, " 天 ")
		if !ok {
			return 0, s
		}
		n, _ := strconv.Atoi(days)
		return n, clock
	}
	ad, ac := parts(a)
	bd, bc := parts(b)
	return cmp.Or(cmp.Compare(ad, bd), strings.Compare(ac, bc))
}

func (a *app) softwareDetails(o *outFlags, s *session, devices []*swtele.Device, verdicts map[*swtele.Device]lifecycle.Verdict) error {
	o.schema = "swtele.assets.software.detail.v1"
	t := &report.Table{Columns: []string{"设备", "地址", "平台", "型号", "运行版本", "在线时长", "观测时间", "证据状态", "合规"}}
	rows := make([]softwareDetail, 0, len(devices))
	for _, d := range devices {
		row := softwareDetail{
			DeviceID: d.Identity.ID, Device: d.Name(), Mgmt: d.Identity.Mgmt, Platform: d.Identity.Platform,
			Model: cmp.Or(d.System.Model, d.Identity.Model), Version: d.RunningVersion(), Coverage: d.Coverage.Status(swtele.DimVersion),
			ObservedAt: d.CollectedAt(swtele.DimVersion), Compliance: verdicts[d].Status,
		}
		uptime := "-"
		if up, ok := d.System.Uptime.Get(); row.Coverage.Usable() && ok {
			row.UptimeSeconds = swtele.Some(int64(up / time.Second))
			uptime = uptimeText(up)
		}
		model := dash(row.Model)
		if d.System.ModelFrom == "neighbor" && d.System.Model != "" {
			model = modelText(d)
		}
		t.Add(row.Device, row.Mgmt.String(), platformText(row.Platform), model, dash(row.Version),
			uptime, s.clk.time(row.ObservedAt), coverageText[row.Coverage], dash(lifecycleText[row.Compliance]))
		rows = append(rows, row)
	}
	return emitSummaries(a, o, "设备运行版本", t, rows, matched(len(rows), len(s.devs), "台设备"))
}
