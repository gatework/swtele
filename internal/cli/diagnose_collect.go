package cli

import (
	"errors"
	"maps"
	"net/netip"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
)

type diagnosticStage struct {
	Step         string               `json:"step"`
	Status       string               `json:"status"`
	Dimensions   []evidence.Dimension `json:"dimensions"`
	Devices      []diagnosticProbe    `json:"devices,omitempty"`
	Batch        string               `json:"batch,omitempty"`
	CollectionID string               `json:"collection_id,omitempty"`
	Partial      []string             `json:"partial,omitempty"`
	Failed       []string             `json:"failed,omitempty"`
}

type diagnosticProbe struct {
	Mgmt        string               `json:"mgmt"`
	Pending     []evidence.Dimension `json:"pending,omitempty"`
	Reused      []evidence.Dimension `json:"reused,omitempty"`
	Unsupported []evidence.Dimension `json:"unsupported,omitempty"`
	Commands    []string             `json:"commands,omitempty"`
}

func (d *diagnosticSnapshot) locationHosts(o diagnosticOptions) ([]string, error) {
	if d.ambiguous {
		return nil, invalid("端点或范围存在冲突，补采前请先消歧")
	}
	if o.Device {
		return nil, nil
	}
	if !d.unlocated() {
		return slices.Sorted(maps.Keys(d.locator)), nil
	}
	// A gateway sighting or a known opposite endpoint cannot authorize
	// searching for a host whose attachment remains unknown.
	if !o.selected || d.s.r.Inventory == nil {
		return nil, invalid("未定位端点，补采需要 --select 明确限定相关交换机")
	}
	ids := o.sel.inventory(d.s.r.Inventory)
	if err := checkRefreshScope(o.sel.flags, len(ids), d.s.r.Inventory.Len()); err != nil {
		return nil, err
	}
	if len(d.locator) > 0 {
		return slices.Sorted(maps.Keys(d.locator)), nil
	}
	var hosts []string
	for _, id := range ids {
		if o.siteMatches(id.Site) {
			hosts = append(hosts, id.Mgmt.String())
		}
	}
	if len(hosts) == 0 {
		return nil, invalid("所选站点与设备清单没有匹配的补采对象")
	}
	slices.Sort(hosts)
	return hosts, nil
}

func (o *diagnosticOptions) locatorDimensions() []evidence.Dimension {
	for _, target := range []string{o.target, o.To} {
		if _, err := netip.ParseAddr(target); err == nil {
			return dimsLocate
		}
	}
	return []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimMAC}
}

func (d *diagnosticSnapshot) unlocated() bool {
	return slices.ContainsFunc(d.result.Locations, func(l diagnosticEnd) bool { return l.Attachment == nil })
}

// Check the union before the first dial, including inferred peers and
// transit devices. The actual inspection scope is checked again on relocation.
func (d *diagnosticSnapshot) checkScope(hosts []string) error {
	n := len(d.scope)
	for _, host := range hosts {
		if _, found := d.scope[host]; !found {
			n++
		}
	}
	return checkTriageScope(n, d.s.r.Inventory.Len())
}

// A locator round can identify a previously unknown endpoint. A move of
// an existing attachment requires a new, explicitly requested diagnosis.
func (a *app) collectDiagnosis(cmd *cobra.Command, first *diagnosticSnapshot, o diagnosticOptions) (*diagnosticSnapshot, error) {
	hosts, err := first.locationHosts(o)
	if err != nil {
		return nil, err
	}
	if err := first.checkScope(hosts); err != nil {
		return nil, err
	}
	cur := first
	var stages []diagnosticStage
	if len(hosts) > 0 {
		stage, next, err := a.diagnosticStage(cmd, cur, o, "locate", hosts, o.locatorDimensions())
		if err != nil {
			return nil, err
		}
		cur = next
		stages = append(stages, stage)
		if o.dry && stage.Status == "planned" {
			stages = append(stages, diagnosticStage{Step: "inspect", Status: "conditional", Dimensions: o.Dimensions()})
			cur.result.Stages = stages
			return cur, nil
		}
		if cur.ambiguous || cur.unlocated() || stage.Status == "partial" {
			cur.result.Stages = stages
			cur.result.Gaps = append(cur.result.Gaps, "定位证据仍不充分，未扩大补采范围")
			cur.result.Review = diagnosticComparison(first, cur, false)
			return cur, nil
		}
		scopeErr := cur.checkScope(hosts)
		if first.targetChanged(cur) || scopeErr != nil {
			cur.result.Stages = stages
			cur.result.Gaps = append(cur.result.Gaps, "定位对象或路径范围已变化，暂停运行检查，请重新确认补采范围")
			if scopeErr != nil {
				cur.result.Gaps = append(cur.result.Gaps, scopeErr.Error())
			}
			cur.result.Review = diagnosticComparison(first, cur, false)
			cur.result.Review.Status = "target_changed"
			return cur, nil
		}
	}
	scope := slices.Sorted(maps.Keys(cur.scope))
	stage, last, err := a.diagnosticStage(cmd, cur, o, "inspect", scope, o.Dimensions())
	if err != nil {
		if len(stages) == 0 || stages[0].Batch == "" || stage.Batch != "" || stage.CollectionID != "" {
			return nil, err
		}
		// The locator publication has already committed. Preserve its
		// evidence and the failed plan, without exposing connector text.
		stage.Status = "failed"
		stages = append(stages, stage)
		cur.result.Stages = stages
		cur.result.Gaps = append(cur.result.Gaps, "定位批次已发布，运行检查失败，无法确认故障是否排除")
		cur.result.Review = diagnosticComparison(first, cur, false)
		a.readErr = errors.Join(a.readErr, collectionDiagnostic(collectionError(stages[0].Batch, "运行检查", err)))
		return cur, nil
	}
	stages = append(stages, stage)
	last.result.Stages = stages
	if !o.dry {
		last.result.Review = diagnosticComparison(first, last, stage.Status == "collected")
	}
	return last, nil
}

func (a *app) diagnosticStage(cmd *cobra.Command, d *diagnosticSnapshot, o diagnosticOptions, step string, hosts []string, dims []evidence.Dimension) (diagnosticStage, *diagnosticSnapshot, error) {
	stage := diagnosticStage{Step: step, Dimensions: dims, Status: "reused"}
	r := d.s.r
	plan, req, err := r.DiagnosticPlan(cmd.Context(), d.base, hosts, o.sel.flags, o.filter.site, dims, o.maxAge)
	if errors.Is(err, bootstrap.ErrNoTargets) {
		return stage, nil, invalid("补采对象超出可用设备清单或所选范围，未放宽设备选择器")
	}
	if err != nil {
		return stage, nil, err
	}
	stage.probes(plan)
	if o.dry || stage.Status == "reused" {
		return stage, d, nil
	}
	events, finish := a.collectionProgress(cmd)
	req.Events = events
	res, _, err := a.refreshAndPublish(cmd.Context(), r, r.App, d.base, req)
	stage.CollectionID, stage.Batch = res.CollectionID, res.Batch
	stage.Partial, stage.Failed = res.Partial, res.Failed
	err = errors.Join(err, finish(res.Batch))
	if err != nil {
		if res.Batch != "" || res.CollectionID != "" {
			err = a.publishedError(err, nil, &res)
		}
		return stage, nil, err
	}
	stage.Status = "collected"
	if res.ProjectionStatus == "reused" {
		stage.Status = "reused"
	}
	if len(res.Failed)+len(res.Partial) > 0 {
		stage.Status = "partial"
		a.readErr = errors.Join(a.readErr, errors.New("本次补采证据不完整，不能据此确认故障已排除"))
	}
	if res.Batch == "" {
		return stage, d, nil
	}
	next, err := r.App.Open(cmd.Context(), res.Batch, true)
	if err != nil {
		return stage, nil, a.publishedError(err, nil, &res)
	}
	if step == "locate" && stage.Status == "collected" {
		latest, err := r.App.Ledgers.Latest(cmd.Context())
		if err != nil {
			return stage, nil, a.publishedError(err, nil, &res)
		}
		if latest != res.Batch {
			return stage, nil, a.publishedError(errors.New("补采期间台账已更新，请重新诊断"), nil, &res)
		}
	}
	var prior *diagnosticSnapshot
	if step == "inspect" && stage.Status == "collected" {
		prior = d
	}
	observed, err := a.diagnosticSnapshot(cmd.Context(), r, next, o, prior)
	if err != nil {
		return stage, nil, a.publishedError(err, nil, &res)
	}
	return stage, observed, nil
}

func (stage *diagnosticStage) probes(plan bootstrap.CollectionPlan) {
	for _, p := range plan.Devices {
		stage.Devices = append(stage.Devices, diagnosticProbe{Mgmt: p.Device.Mgmt.String(), Pending: p.Pending, Reused: p.Reused, Unsupported: p.Unsupported, Commands: p.Commands})
		if len(p.Pending) > 0 {
			stage.Status = "planned"
		}
	}
}
