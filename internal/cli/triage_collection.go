package cli

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
)

// Scope the catalog before computing probes, coverage and stored decisions.
// Device-only checks cannot produce an interface finding.
func triageRules(category string, portOnly bool) (map[assess.RuleID]bool, error) {
	cat, err := check.Catalog()
	if err != nil {
		return nil, err
	}
	rules := map[assess.RuleID]bool{}
	for _, id := range cat.IDs() {
		rule, _ := cat.Lookup(id)
		if category != "" && string(rule.Meta().Category) != category {
			continue
		}
		if portOnly && !portRule(id) {
			continue
		}
		rules[id] = true
	}
	if category == "" || category == string(assess.CategoryRuntime) {
		rules[priority.LinkDown], rules[priority.AggregateDown] = true, true
	}
	if !portOnly && (category == "" || category == string(assess.CategoryCompliance)) {
		for status := range lifecycleText {
			rules[assess.RuleID("lifecycle."+string(status))] = true
		}
	}
	return rules, nil
}

func portRule(id assess.RuleID) bool {
	family, _, _ := strings.Cut(string(id), ".")
	switch family {
	case "capacity", "counters", "flap", "lag", "link", "optics":
		return true
	case "config":
		return id != "config.stale"
	case "stack":
		return id == "stack.link"
	case "stp":
		return id == "stp.down_port" || id == "stp.edge_unguarded"
	}
	return false
}

// Both preview and execution authorize the same inventory identities. A
// replacement must first be established by an explicit collection.
func triagePlan(ctx context.Context, r *bootstrap.Resources, base *workflow.View, dims []evidence.Dimension, age time.Duration, sel selection) (bootstrap.CollectionPlan, []*swtele.Device, error) {
	plan, targets, err := r.DimensionPlan(ctx, base, dims, age, sel.positional, sel.flags)
	if err != nil {
		return bootstrap.CollectionPlan{}, nil, err
	}
	if err := checkTriageScope(len(targets), r.Inventory.Len()); err != nil {
		return bootstrap.CollectionPlan{}, nil, err
	}
	for _, d := range targets {
		if old := base.Ledger.ByMgmt(d.Identity.Mgmt); old != nil && !old.SameObservation(d.Identity) {
			return bootstrap.CollectionPlan{}, nil, invalid("台账与设备清单身份不一致，已停止补采，请先采集新台账")
		}
	}
	return plan, targets, nil
}

// Resolve selectors, TTL and runtime dimensions identically for preview and execution.
func (t *triageOptions) prepareCollection(cmd *cobra.Command, a *app, args []string, sp *refreshSpec) error {
	sel, err := selectDevices(cmd, args)
	if err != nil {
		return err
	}
	if !sel.positive(cmd) {
		return invalid("补采需要指定设备，请缩小范围")
	}
	if !cmd.Flags().Changed("max-age") {
		sp.maxAge = nboot.DefaultRuntimeTTL.String()
	}
	age, err := parseAge(sp.maxAge)
	if err != nil || age <= 0 {
		return invalid("--max-age 需要正时长")
	}
	sp.dims, err = t.dimensions()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	r, err := a.openResources(ctx, bootstrap.Settings{Query: true, ReadOnly: t.dry, ExistingInventory: true, NativeOnly: true, Kind: "runtime"})
	if err != nil {
		return err
	}
	if r.Inventory == nil {
		return invalid("补采需要已有的设备清单")
	}
	if !t.dry {
		return nil
	}
	base, err := r.App.CollectionBase(ctx, false)
	if err != nil {
		return err
	}
	plan, _, err := triagePlan(ctx, r, base, sp.dims, age, sel)
	if err != nil {
		return err
	}
	return a.describeCollection(r, plan)
}

func checkTriageScope(n, total int) error {
	if n < 1 || n > maxRefresh || total > 1 && n >= total {
		return invalid("补采范围为 %d 台，请指定 1 至 %d 台且小于全网的范围", n, maxRefresh)
	}
	return nil
}

func (t *triageOptions) dimensions() ([]evidence.Dimension, error) {
	cat, err := check.Catalog()
	if err != nil {
		return nil, err
	}
	var dims []evidence.Dimension
	if t.ruleMatches(priority.LinkDown) || t.ruleMatches(priority.AggregateDown) {
		dims = append(dims, swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates)
	}
	for _, id := range cat.IDs() {
		rule, _ := cat.Lookup(id)
		meta := rule.Meta()
		if !t.ruleMatches(id) {
			continue
		}
		if slices.Contains(meta.Requires, swtele.DimConfig) {
			if len(t.rules) > 0 || t.category != "" {
				return nil, invalid("值班补采只读取运行态，配置规则请另行采集后只读检查")
			}
			continue
		}
		for _, dim := range meta.Requires {
			if dim == check.DimRoutingPeers {
				dims = append(dims, swtele.DimOSPF, swtele.DimBGP)
			} else {
				dims = append(dims, dim)
			}
		}
	}
	if slices.Contains(dims, swtele.DimFlap) || slices.Contains(dims, swtele.DimLogs) || slices.Contains(dims, swtele.DimCounters) || slices.Contains(dims, swtele.DimOptics) {
		dims = append(dims, swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates)
	}
	for status := range lifecycleText {
		if t.ruleMatches(assess.RuleID("lifecycle." + string(status))) {
			dims = append(dims, swtele.DimVersion)
			break
		}
	}
	if len(dims) == 0 {
		return nil, invalid("筛选后无可补采的运行维度")
	}
	slices.Sort(dims)
	return slices.Compact(dims), nil
}
