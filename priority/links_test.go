package priority_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/priority"
)

func TestMissingAlternatePeerDoesNotProveAllUplinksLost(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"absent", "replaced", "unobserved"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			const second = "GE1/0/2"
			a, b, c := node(1, "access", 1), node(2, "core", 1), node(3, "core", 1)
			physical(a, second, swtele.StateUp)
			connect(a, b, port, port)
			connect(a, c, second, port)
			opts := priority.Options{Prior: ledger.New("before", a.Observed, []*swtele.Device{a, b, c}), MaxSkew: time.Minute}
			if scenario == "unobserved" {
				opts.Prior = ledger.NewWithInventory("before", a.Observed, []*swtele.Device{a, b}, []device.Device{a.Identity, b.Identity, c.Identity})
			}

			left, right := node(1, "access", 2), node(2, "core", 2)
			physical(left, port, swtele.StateDown)
			physical(left, second, swtele.StateUp)
			physical(right, port, swtele.StateDown)
			devs := []*swtele.Device{left, right}
			if scenario == "replaced" {
				replacement := node(3, "core", 2)
				replacement.Identity.ID = "replacement"
				devs = append(devs, replacement)
			}
			e := engine(opts, priority.Policy{}, devs...)
			fs := e.Findings(left)
			if len(fs) != 1 {
				t.Fatalf("missing known outage: %+v", fs)
			}
			if r := e.Evaluate(left, fs[0]); r.Priority != priority.P1 || r.Critical || r.Group == "" {
				t.Fatalf("lost peer visibility incorrectly proved total outage: %+v", r)
			}
		})
	}
}

func TestDirectCableUsesOneObservationWindow(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"missing neighbor time", "missing interface time", "skew across dimensions", "skew across peers", "skew across former peers"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			const second = "GE1/0/2"
			a, b, c := node(1, "access", 100), node(2, "core", 100), node(3, "core", 100)
			physical(a, port, swtele.StateDown)
			physical(b, port, swtele.StateDown)
			connect(a, b, port, port)
			var opts priority.Options
			wantLinks := 1
			switch scenario {
			case "missing neighbor time":
				delete(b.Collected, swtele.DimNeighbors)
			case "missing interface time":
				delete(a.Collected, swtele.DimInterfaces)
			case "skew across dimensions":
				opts.MaxSkew = time.Minute
				b.Collected[swtele.DimNeighbors] = time.Unix(45, 0)
				a.Collected[swtele.DimInterfaces] = time.Unix(155, 0)
			case "skew across peers", "skew across former peers":
				wantLinks = 2
				opts.MaxSkew = time.Minute
				physical(a, second, swtele.StateDown)
				physical(c, port, swtele.StateDown)
				connect(a, c, second, port)
				b.Collected[swtele.DimNeighbors] = time.Unix(45, 0)
				c.Collected[swtele.DimNeighbors] = time.Unix(155, 0)
				if scenario == "skew across former peers" {
					opts.Prior = ledger.New("before", a.Observed, []*swtele.Device{a, b, c})
					a, b, c = node(1, "access", 300), node(2, "core", 300), node(3, "core", 300)
					physical(a, port, swtele.StateDown)
					physical(a, second, swtele.StateDown)
					physical(b, port, swtele.StateDown)
					physical(c, port, swtele.StateDown)
				}
			}
			e := engine(opts, priority.Policy{}, a, b, c)
			fs := e.Findings(a)
			if len(fs) != wantLinks {
				t.Fatalf("unexpected physical outages: %+v", fs)
			}
			// In the two-uplink cases each cable remains individually
			// verifiable even though the combined sample spans two windows.
			for _, f := range fs {
				rank := e.Evaluate(a, f)
				if rank.Priority != priority.P1 || rank.Critical || (rank.Group != "") != (wantLinks == 2) {
					t.Errorf("independent pairwise windows cannot prove total outage: %+v", rank)
				}
			}
		})
	}
}
