package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

// DiagnosticPlan refuses to widen a failed or ambiguous resolution. Every
// address is a management address proven by the caller, never an endpoint.
// DimensionPlan applies transport authorization and compiles the real probes.
func (r *Resources) DiagnosticPlan(ctx context.Context, base *workflow.View, hosts []string, filter device.Selector, site string, dims []evidence.Dimension, age time.Duration) (CollectionPlan, workflow.RefreshRequest, error) {
	var req workflow.RefreshRequest
	if len(hosts) == 0 || len(dims) == 0 || age <= 0 || r.Inventory == nil {
		return CollectionPlan{}, req, ErrNoTargets
	}
	if len(hosts) > workflow.MaxQueryRefresh {
		return CollectionPlan{}, req, workflow.ErrRefreshLimit
	}
	terms := make([]string, 0, len(hosts))
	var supported []evidence.Dimension
	for _, host := range hosts {
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.Zone() != "" {
			return CollectionPlan{}, req, ErrNoTargets
		}
		id, ok := r.Inventory.ByAddr(ip)
		if !ok || !SupportsTelemetry(id) || site != "" && !strings.EqualFold(site, id.Site) {
			return CollectionPlan{}, req, ErrNoTargets
		}
		if d := base.Ledger.ByMgmt(ip); d != nil && !d.SameObservation(id) {
			return CollectionPlan{}, req, errors.New("台账与设备清单身份不一致，已停止补采")
		}
		terms = append(terms, "ip="+ip.String())
		supported = append(supported, r.App.QueryDimensions(swtele.New(id, time.Time{}), dims)...)
	}
	exact, err := device.ParseSelector(terms...)
	if err != nil {
		return CollectionPlan{}, req, err
	}
	plan, targets, err := r.DimensionPlan(ctx, base, dims, age, exact, filter)
	if err != nil {
		return plan, req, err
	}
	if len(targets) != len(hosts) || len(supported) == 0 {
		return plan, req, ErrNoTargets
	}
	// A platform without a probe cannot provide a sample. Keep this visible
	// in the plan without requesting that dimension from every other host.
	applicable := slices.DeleteFunc(slices.Clone(dims), func(dim evidence.Dimension) bool { return !slices.Contains(supported, dim) })
	req = workflow.RefreshRequest{Devices: targets, Dims: applicable, MaxAge: age, Inventory: true, StrictReuse: true}
	return plan, req, nil
}
