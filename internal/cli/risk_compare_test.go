package cli

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

func TestRiskTransitionsDistinguishOSPFProcesses(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for n, down := range []string{"1", "2"} {
		d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at.Add(time.Duration(n)*time.Hour))
		d.Observe(swtele.DimOSPF, evidence.StatusComplete)
		d.Collect(swtele.DimOSPF, d.Observed)
		for _, process := range []string{"1", "2"} {
			p := swtele.Peer{
				Proto: swtele.ProtoOSPF, Process: process, Family: "ipv4",
				Address: netip.MustParseAddr("192.0.2.2"), RouterID: "192.0.2.2",
				State: "Full", Established: true,
			}
			if process == down {
				p.State, p.Established = "Down", false
			}
			d.L3.Peers = append(d.L3.Peers, p)
		}
		l.save(t, d)
	}
	for _, tc := range []struct{ name, process string }{
		{name: "new", process: "2"},
		{name: "resolved", process: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var fs []assess.Finding
			l.run(
				t,
				ExitOK,
				&fs,
				"risk", "--rule", "routing.peer_down", "--"+tc.name,
			)
			if len(fs) != 1 || findingField(fs[0], "process") != tc.process {
				t.Fatalf("want process %s, got %+v", tc.process, fs)
			}
		})
	}
}
