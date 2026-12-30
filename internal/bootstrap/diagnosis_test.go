package bootstrap

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestDiagnosticPlanAndDialerStayInsideScope(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	r := Resources{App: f.app, Inventory: f.c.inv.Inventory, runtime: f.c}
	filter, err := device.ParseSelector("site=hq")
	if err != nil {
		t.Fatal(err)
	}
	dims := []evidence.Dimension{swtele.DimCPU}
	for _, hosts := range [][]string{nil, {"192.0.2.1", "192.0.2.3"}, {"192.0.2.7"}, {"edge*"}} {
		if _, _, err := r.DiagnosticPlan(ctx, f.parent, hosts, filter, "hq", dims, time.Hour); !errors.Is(err, ErrNoTargets) {
			t.Fatalf("plan accepted unresolved hosts %v: %v", hosts, err)
		}
	}
	hosts := []string{"192.0.2.1"}
	plan, req, err := r.DiagnosticPlan(ctx, f.parent, hosts, filter, "hq", dims, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.dial.opened) != 0 || len(plan.Devices) != 1 || !slices.Equal(plan.Devices[0].Pending, dims) {
		t.Fatalf("unsafe preview: %+v", plan)
	}
	result, next, err := r.App.Refresh(ctx, f.parent, req)
	if err != nil {
		t.Fatal(err)
	}
	if result.Batch == "" || len(f.dial.opened) != 1 || f.dial.opened[0].String() != hosts[0] || f.dial.configReads != 0 || !slices.Equal(f.dial.asked, plan.Devices[0].Commands) {
		t.Fatalf("execution drifted: hosts=%v commands=%v", f.dial.opened, f.dial.asked)
	}
	plan, req, err = r.DiagnosticPlan(ctx, next, hosts, filter, "hq", dims, time.Hour)
	if err != nil || !slices.Equal(plan.Devices[0].Reused, dims) || len(plan.Devices[0].Commands) != 0 {
		t.Fatalf("reuse lost: %+v err=%v", plan, err)
	}
	result, _, err = r.App.Refresh(ctx, next, req)
	if err != nil || result.Batch != "" || len(f.dial.opened) != 1 {
		t.Fatalf("reuse redialed or published a phantom sample: %v", err)
	}
}
