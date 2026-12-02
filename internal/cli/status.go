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

	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/term"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

type deviceCollection struct {
	Device         device.Device `json:"device"`
	Receipt        cache.Receipt `json:"receipt"`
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
		row.Device, row.Receipt = rc.Device, rc
		out[rc.Device.Mgmt] = row
	}
	return out
}

func (a *app) collectionStatus(cmd *cobra.Command) error {
	ctx := cmd.Context()
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	r, err := a.resources(ctx, true, a.batch != "")
	if err != nil {
		return err
	}
	l, m, err := r.App.Ledgers.LoadSelected(ctx, a.batch, ledger.Selection{Selectors: []device.Selector{sel}})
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
		Batch    string             `json:"batch,omitempty"`
		Snapshot string             `json:"snapshot_id,omitempty"`
		Devices  []deviceCollection `json:"devices"`
	}{m.Batch, m.SnapshotID, []deviceCollection{}}
	t := term.NewTable("设备", "最近尝试", "台账观测", "完整维度", "已采维度", "失败维度", "结果")
	incomplete := len(known) == 0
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
	}
	if err != nil {
		return err
	}
	if incomplete {
		return fmt.Errorf("%w: 部分设备缺少完整的本次观测", ncli.ErrNoData)
	}
	return nil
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
		key := cache.DeviceKey(id, id.Labels["view"])
		if !row.Device.Mgmt.IsValid() || cache.DeviceKey(row.Device, row.Device.Labels["view"]) != key {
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
