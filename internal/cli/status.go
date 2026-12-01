package cli

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/report"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

type deviceStatus struct {
	model       *swtele.Device
	persistedAt time.Time
	Device      device.Device `json:"device"`
	Receipt     cache.Receipt `json:"receipt"`
	Attempt     time.Time     `json:"last_attempt,omitzero"`
	Observed    time.Time     `json:"observed_at,omitzero"`
}

func (s *deviceStatus) summary() (string, bool) {
	if s.Receipt.Failure != "" {
		return string(s.Receipt.Failure), false
	}
	for _, d := range s.Receipt.Dimensions {
		if d.Status == evidence.StatusFailed || d.Status == evidence.StatusPartial {
			return "部分维度缺少证据", false
		}
	}
	if s.Observed.IsZero() {
		return "暂无观测", false
	}
	return "已观测", true
}

// ledgerStatus reads the receipts of a named batch, including batches written before receipts existed.
func ledgerStatus(v *workflow.View) map[netip.Addr]deviceStatus {
	rows := map[netip.Addr]deviceStatus{}
	if v == nil {
		return rows
	}
	for _, d := range v.Ledger.Devices() {
		rows[d.Identity.Mgmt] = deviceStatus{model: d, Device: d.SelectionIdentity(d.Identity), Observed: d.Observed, persistedAt: d.Observed, Receipt: workflow.StoredReceipt(d, cache.SourceStored, nil)}
	}
	for _, rc := range v.Manifest.Receipts {
		row := rows[rc.Device.Mgmt]
		row.Device, row.Receipt, row.persistedAt = row.model.SelectionIdentity(rc.Device), rc, v.Manifest.At
		rows[rc.Device.Mgmt] = row
	}
	for _, host := range v.Manifest.Failed {
		h, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		row := rows[h]
		row.Device.Mgmt = h
		if row.Receipt.Failure == "" {
			row.Receipt.Failure = failure.CodeIncomplete
		}
		rows[h] = row
	}
	return rows
}

func (s *deviceStatus) withAttempt(st cache.Status) {
	s.Attempt = st.LastAttempt
	if !st.LastAttempt.After(s.persistedAt) {
		return
	}
	if st.Receipt != nil {
		s.Receipt = *st.Receipt
	}
	s.Receipt.Failure = st.Failure
}

func (a *app) collectionCmd() *cobra.Command {
	group := &cobra.Command{Use: "collection", Short: "查看采集状态"}
	var o outFlags
	cmd := &cobra.Command{Use: "status", Short: "查看设备的观测时间、维度覆盖与最近采集失败原因", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.collectionStatus(cmd, &o) },
	}
	cmd.Flags().StringArray("select", nil, "包含匹配设备，可重复")
	o.add(cmd, 100)
	group.AddCommand(cmd)
	return group
}

func (a *app) collectionStatus(cmd *cobra.Command, o *outFlags) error {
	ctx := cmd.Context()
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return invalid("无效的设备选择器：%w", err)
	}
	r, err := a.load(ctx)
	if err != nil {
		return err
	}
	v, err := r.App.Open(ctx, a.batch, false)
	if err != nil && (!errors.Is(err, ledger.ErrNoBatch) || a.batch != "") {
		return friendly(err)
	}
	known := ledgerStatus(v)
	var raw *snapshot.Store
	if a.batch == "" {
		raw, err = snapshot.Open(filepath.Join(r.Data, "raw"))
		if err != nil {
			return err
		}
		hosts, err := raw.StatusHosts()
		if err != nil {
			return err
		}
		for _, addr := range hosts {
			if _, ok := known[addr]; !ok {
				known[addr] = deviceStatus{Device: device.Device{Mgmt: addr, ID: addr.String()}}
			}
		}
		if r.App.Refresher != nil {
			ids, err := r.App.Refresher.Targets(device.Selector{}, nil)
			if err != nil {
				return err
			}
			for _, d := range ids {
				row := known[d.Mgmt]
				row.Device = row.model.SelectionIdentity(d)
				known[d.Mgmt] = row
			}
		}
	}
	if len(known) == 0 {
		return friendly(ledger.ErrNoBatch)
	}
	return a.renderStatus(cmd, sel, o, clock{loc: r.Location}, raw, known)
}

func (a *app) renderStatus(cmd *cobra.Command, sel device.Selector, o *outFlags, clk clock, raw *snapshot.Store, known map[netip.Addr]deviceStatus) error {
	t := &report.Table{Columns: []string{"设备", "最近尝试", "最近观测", "完整维度", "采集结果"}}
	var rows []deviceStatus
	for _, h := range slices.SortedFunc(maps.Keys(known), netip.Addr.Compare) {
		row := known[h]
		if !sel.MayMatchAddress(h) {
			continue
		}
		var alias string
		if raw != nil {
			st, ok, err := raw.Status(cmd.Context(), h)
			if err != nil {
				return err
			}
			if ok {
				row.withAttempt(st)
				if st.Receipt != nil {
					observed := swtele.Device{Identity: st.Receipt.Device}
					row.Device = observed.SelectionIdentity(row.Device)
					alias = st.Receipt.Device.Name
				}
			}
		}
		if !row.model.Matches(sel, row.Device, alias) {
			continue
		}
		row.Receipt.Device = row.Device
		var complete int
		for _, d := range row.Receipt.Dimensions {
			if d.Status.Complete() {
				complete++
			}
		}
		state, ok := row.summary()
		if !ok {
			a.incomplete = true
		}
		rows = append(rows, row)
		t.Add(row.Device.Label(), clk.time(row.Attempt), clk.time(row.Observed), fmt.Sprintf("%d/%d", complete, len(row.Receipt.Dimensions)), state)
	}
	if len(rows) == 0 {
		return fmt.Errorf("没有设备匹配：%s", sel.String())
	}
	return a.emit(o, "采集状态", t, rows)
}
