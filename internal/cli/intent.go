package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func (o *atomicOptions) configReport(name string, a *app, v *workflow.View, d *swtele.Device, old *workflow.View) error {
	meta := o.metadata(a, v.Ledger.Batch)
	if old != nil {
		meta["comparison_batch"] = old.Ledger.Batch
	}
	if name == "intent" {
		r := v.Intent(d, o.port, old)
		if o.target == "" {
			r.Current.CollectionID = publicCollectionID(r.Current.CollectionID)
			if r.Previous != nil {
				r.Previous.CollectionID = publicCollectionID(r.Previous.CollectionID)
			}
		}
		if a.outputFormat(o.out.format) == "json" {
			return a.invocation.WriteResult(r, meta)
		}
		if r.Previous != nil {
			printIntent(a, *r.Previous)
		}
		printIntent(a, r.Current)
		for _, c := range r.Changes {
			fmt.Fprintf(a.out(), "%s　%s → %s\n", intentField(c.Field), c.Before, c.After)
			if c.Added != "" || c.Removed != "" {
				fmt.Fprintf(a.out(), "  新增 VLAN %s　移除 VLAN %s\n", dash(c.Added), dash(c.Removed))
			}
		}
		if r.Status == "compared" && len(r.Changes) == 0 {
			fmt.Fprintln(a.out(), "两次配置观测之间未见字段变化。")
		}
		printAtomicGaps(a, r.Gaps)
		return nil
	}
	r := v.Drift(d, o.port)
	if o.target == "" {
		r.Current.CollectionID = publicCollectionID(r.Current.CollectionID)
		for i := range r.Runtime {
			publicRef(&r.Runtime[i])
		}
	}
	if a.outputFormat(o.out.format) == "json" {
		return a.invocation.WriteResult(r, meta)
	}
	printIntent(a, r.Current)
	for _, f := range r.Fields {
		switch f.State {
		case swtele.ComparisonMatch:
			fmt.Fprintf(a.out(), "%s　一致　%s\n", intentField(f.Field), f.Actual)
		case swtele.ComparisonDrift:
			fmt.Fprintf(a.out(), "%s　偏差　配置 %s　运行 %s\n", intentField(f.Field), f.Expected, f.Actual)
		case swtele.ComparisonUnknown:
			fmt.Fprintf(a.out(), "%s　无法判断（%s）\n", intentField(f.Field), f.Reason)
		case swtele.ComparisonNotApplicable:
			fmt.Fprintf(a.out(), "%s　不适用\n", intentField(f.Field))
		}
	}
	printAtomicGaps(a, r.Gaps)
	return nil
}

func printIntent(a *app, e workflow.ConfigEvidence) {
	at := "时间未知"
	if !e.ObservedAt.IsZero() {
		at = e.ObservedAt.Format(time.RFC3339)
	}
	fmt.Fprintf(a.out(), "台账 %s　%s　配置 %s　%s　%s\n", e.Batch, e.Port, e.Coverage, e.Source, at)
	if !e.BackupAt.IsZero() {
		fmt.Fprintf(a.out(), "备份 %s　%s\n", e.BackupCoverage, e.BackupAt.Format(time.RFC3339))
	}
	if e.Reused {
		fmt.Fprintln(a.out(), "复用已有观测，未重新采集。")
	}
	p := e.Values
	if p == nil {
		return
	}
	id := "—"
	if p.PVID != 0 {
		id = strconv.Itoa(p.PVID)
	}
	fmt.Fprintf(a.out(), "管理状态 %s　模式 %s　PVID %s　允许 VLAN %s　聚合 %s\n", dash(string(p.Admin)), dash(string(p.Mode)), id, dash(p.Allowed), dash(p.Aggregate))
	if len(p.Defaulted) > 0 {
		var names []string
		for _, key := range p.Defaulted {
			names = append(names, intentField(key))
		}
		fmt.Fprintln(a.out(), "采用平台默认值的字段", strings.Join(names, "、"))
	}
}

func intentField(field string) string {
	if field == "allowed" {
		field = "vlans"
	}
	return driftNames[field]
}
