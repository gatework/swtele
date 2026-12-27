package cli

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

type deviceCollection struct {
	Device         device.Device `json:"device"`
	Receipt        cache.Receipt `json:"receipt"`
	LedgerAdmitted bool          `json:"ledger_admitted"`
	Observed       time.Time     `json:"observed_at,omitzero"`
	Attempt        time.Time     `json:"last_attempt,omitzero"`
	AttemptFailure failure.Code  `json:"attempt_failure,omitempty"`
	Unpublished    bool          `json:"unpublished_attempt,omitempty"`
	Complete       int           `json:"complete_dimensions"`
	Collected      int           `json:"collected_dimensions"`
	Failed         int           `json:"failed_dimensions"`
	Gap            string        `json:"reason,omitempty"`
}

func observedMembers(l *ledger.Ledger, m ledger.Manifest, sel device.Selector) map[netip.Addr]deviceCollection {
	out := map[netip.Addr]deviceCollection{}
	if l == nil {
		return out
	}
	round := m.Round()
	for _, d := range l.Devices() {
		row := deviceCollection{Device: d.Identity, Observed: d.Observed, Receipt: workflow.StoredReceipt(d, cache.SourceStored, nil), Gap: round.HostGap(d.Identity.Mgmt.String())}
		row.LedgerAdmitted = row.Gap == ""
		for _, dim := range d.Coverage.Dimensions() {
			st := round.Status(d, dim)
			if st.Complete() {
				row.Complete++
			}
			if st.Usable() {
				row.Collected++
			}
			if st == evidence.StatusFailed {
				row.Failed++
			}
		}
		if slices.Contains(m.Partial, d.Identity.Mgmt.String()) && row.Gap == "" {
			row.Gap = "partial"
		}
		out[d.Identity.Mgmt] = row
	}
	for h, id := range m.Unavailable {
		if sel.Match(id) {
			out[id.Mgmt] = deviceCollection{Device: id, Receipt: cache.Receipt{Device: id, Source: cache.SourceUnavailable}, Gap: round.HostGap(h)}
		}
	}
	for _, rc := range m.Receipts {
		if !sel.Match(rc.Device) {
			continue
		}
		row := out[rc.Device.Mgmt]
		if row.Device.Mgmt.IsValid() && swtele.ObservationKey(row.Device) != rc.DeviceKey() {
			// The receipt describes a replacement, not the inherited measurements.
			row = deviceCollection{Gap: "no_observation"}
		}
		if ledger.IdentityConflict(rc) {
			row.LedgerAdmitted, row.Gap = false, "identity_mismatch"
		}
		row.Device, row.Receipt = rc.Device, rc
		out[rc.Device.Mgmt] = row
	}
	return out
}

func (a *app) collectionStatus(cmd *cobra.Command) error {
	ctx := cmd.Context()
	sel, err := deviceSelector(cmd)
	if err != nil {
		return err
	}
	r, err := a.resources(ctx, true, a.batch != "")
	if err != nil {
		return err
	}
	v, err := r.App.OpenSelected(ctx, a.batch, true, ledger.Selection{Selectors: []device.Selector{sel}})
	var l *ledger.Ledger
	var m ledger.Manifest
	if v != nil {
		l, m = v.Ledger, v.Manifest
	}
	if err != nil && (a.batch != "" || !errors.Is(err, ledger.ErrNoBatch)) {
		return friendly(err)
	}
	known := observedMembers(l, m, sel)
	if a.batch == "" {
		attempts, err := r.Attempts(ctx, sel)
		if err != nil {
			return err
		}
		mergeAttempts(known, attempts, r, sel, m.At)
	}
	result := struct {
		Batch     string                    `json:"batch,omitempty"`
		Snapshot  string                    `json:"snapshot_id,omitempty"`
		Devices   []deviceCollection        `json:"devices"`
		Sources   []ledger.CollectionSource `json:"sources,omitempty"`
		Readiness []queryPreparation        `json:"readiness,omitempty"`
	}{m.Batch, m.SnapshotID, []deviceCollection{}, selectedSources(m.CollectionSources, known, sel), a.collectionReadiness(v, r, sel)}
	t := term.NewTable("设备", "最近尝试", "台账观测", "完整维度", "已采维度", "失败维度", "结果")
	incomplete := len(known) == 0 || sourceGaps(result.Sources) != nil
	for _, h := range slices.SortedFunc(maps.Keys(known), netip.Addr.Compare) {
		row := known[h]
		reason := cmp.Or(string(row.AttemptFailure), string(row.Receipt.Failure), row.Gap)
		if row.Unpublished && reason == "" {
			reason = "unpublished_attempt"
		}
		if reason == "" && (row.Collected == 0 || row.Failed > 0 || row.Complete < row.Collected) {
			reason = "incomplete"
		}
		if reason != "" {
			row.Gap = cmp.Or(row.Gap, reason)
			incomplete = true
		}
		result.Devices = append(result.Devices, row)
		t.Add(row.Device.Label(), statusTime(row.Attempt), statusTime(row.Observed), strconv.Itoa(row.Complete), strconv.Itoa(row.Collected), strconv.Itoa(row.Failed), cmp.Or(reason, "已观测"))
	}
	if a.json {
		err = a.invocation.WriteResult(result, nil)
	} else {
		_, err = t.Render(cmd.OutOrStdout(), 0)
		writeSources(cmd.OutOrStdout(), result.Sources)
		writeReadiness(cmd.OutOrStdout(), result.Readiness)
	}
	if err != nil {
		return err
	}
	if incomplete {
		return fmt.Errorf("%w: 部分设备缺少完整的本次观测", ncli.ErrNoData)
	}
	return nil
}

func selectedSources(sources []ledger.CollectionSource, devices map[netip.Addr]deviceCollection, sel device.Selector) []ledger.CollectionSource {
	if sel.Empty() {
		return sources
	}
	out := slices.Clone(sources)
	excluded := func(host string) bool {
		h, err := netip.ParseAddr(host)
		_, keep := devices[h]
		return err != nil || !keep
	}
	for i, src := range out {
		if len(src.Hosts) == 0 {
			continue
		}
		src.Hosts = slices.DeleteFunc(slices.Clone(src.Hosts), excluded)
		src.Failed = slices.DeleteFunc(slices.Clone(src.Failed), excluded)
		src.DeviceKeys = maps.Clone(src.DeviceKeys)
		maps.DeleteFunc(src.DeviceKeys, func(host, _ string) bool { return excluded(host) })
		src.HostFailures = maps.Clone(src.HostFailures)
		maps.DeleteFunc(src.HostFailures, func(host, _ string) bool { return excluded(host) })
		switch {
		case len(src.Hosts) == 0:
			src.Status, src.Reason = "not_applicable", "outside_selection"
		case len(sources[i].Failed) > 0 && len(src.Failed) == 0 && src.Status == "partial":
			src.Status, src.Reason = "complete", ""
		}
		out[i] = src
	}
	return out
}

func mergeAttempts(known map[netip.Addr]deviceCollection, attempts map[netip.Addr]cache.Status, r *bootstrap.Resources, sel device.Selector, published time.Time) {
	for h, st := range attempts {
		row := known[h]
		id := row.Device
		if r.Inventory != nil && r.Inventory.Len() > 0 {
			current, ok := r.Inventory.ByAddr(h)
			if !ok {
				continue
			}
			id = current
		} else if !id.Mgmt.IsValid() {
			id = device.Device{Mgmt: h}.Normalize()
			if st.Receipt != nil {
				id = st.Receipt.Device
			}
		}
		if !sel.Match(id) {
			continue
		}
		key := swtele.ObservationKey(id)
		if !row.Device.Mgmt.IsValid() || swtele.ObservationKey(row.Device) != key {
			row = deviceCollection{Device: id, Receipt: cache.Receipt{Device: id, Source: cache.SourceUnavailable}, Gap: "no_observation"}
		}
		if st.Receipt == nil || st.Receipt.DeviceKey() == key {
			row.Attempt = st.LastAttempt
			if st.LastAttempt.After(published) || row.Observed.IsZero() && !st.LastAttempt.IsZero() {
				row.Unpublished = true
				row.AttemptFailure = st.Failure
				if st.Receipt != nil {
					row.AttemptFailure = cmp.Or(st.Failure, st.Receipt.Failure)
				}
			}
		}
		known[h] = row
	}
}

func statusTime(at time.Time) string {
	if at.IsZero() {
		return "-"
	}
	return at.Format(time.RFC3339)
}
