package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/swtele"
)

func TestMaintenanceEachMember(t *testing.T) {
	t.Parallel()
	d, peer := loadedBundle(), networkNode(2, "core")
	d.Interfaces.Get("GE1/0/2").Speed = swtele.Some[uint64](20e9)
	for _, m := range d.Aggregates[0].Members {
		networkCable(d, m.Port, peer, m.Port)
	}
	d.Interfaces.Ensure("Po1").Kind = swtele.KindAggregate
	v, o := maintenanceFixture(d, peer)
	before, _ := json.Marshal(v.Ledger.Devices())
	o.EachMember = true
	m := simulate(t, v, d, "Port-channel1", o)
	if m.Object != "members" || len(m.MemberScenarios) != 2 || m.Bundle != nil || len(m.Paths) != 0 {
		t.Fatalf("member simulations must never remove the group: %+v", m)
	}
	a, b := m.MemberScenarios[0], m.MemberScenarios[1]
	if a.Port != "GE1/0/2" || a.CapacityAfter == nil || *a.CapacityAfter != 10e9 || !slices.Contains(a.Risks, "out_overload") || b.CapacityAfter == nil || *b.CapacityAfter != 20e9 || slices.Contains(b.Risks, "out_overload") || m.Verdict != a.Verdict {
		t.Fatalf("different surviving links: %+v", m)
	}
	after, _ := json.Marshal(v.Ledger.Devices())
	if string(before) != string(after) {
		t.Fatal("changed baseline")
	}
	o.budget = new(1)
	if r := simulate(t, v, d, "Po1", o); !slices.Contains(r.Gaps, "traversal_limit") || r.UnverifiedMembers == 0 {
		t.Fatalf("budget silently reset: %+v", r)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := v.Maintenance(ctx, d, "Po1", o); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestMaintenanceEachMemberMissingEvidence(t *testing.T) {
	t.Parallel()
	d := loadedBundle()
	v, o := maintenanceFixture(d, networkNode(2, "core"))
	o.EachMember = true
	for _, target := range []string{"", "Po42", "GE1/0/1"} {
		r, err := v.Maintenance(t.Context(), d, target, o)
		if err != nil || r.ResultStatus() != "partial" || r.Maintenance.Verdict != "unknown" || len(r.Maintenance.MemberScenarios) != 0 {
			t.Fatalf("unexpected fallback for %q: %+v %v", target, r, err)
		}
	}
	d.Aggregates[0].Members[1].Port = "GigabitEthernet1/0/1"
	m := simulate(t, v, d, "Po1", o)
	if m.UnverifiedMembers == 0 || len(m.MemberScenarios) != 0 || m.Verdict != "unknown" {
		t.Fatal(m)
	}
}
