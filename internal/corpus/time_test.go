package corpus_test

import (
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

type timeIndex struct {
	Devices []struct {
		Platform string
		Mgmt     netip.Addr
		Outputs  []struct{ Kind, Status string }
	}
	Explicit map[string]int `json:"explicit_ntp_statuses"`
}

// A mixed archive includes an independent inventory of time probes beside
// raw/. Check every indexed device; never include its identity or output in diagnostics.
func checkTimeIndex(t *testing.T, root string, devs []*swtele.Device) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(root), "time-sync", "index.json"))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var index timeIndex
	if err != nil || json.Unmarshal(b, &index) != nil || len(index.Devices) == 0 {
		t.Fatal("time index unreadable")
	}
	byAddr := make(map[netip.Addr]*swtele.Device, len(devs))
	for _, d := range devs {
		byAddr[d.Identity.Mgmt] = d
	}
	var clocks, ntp, mismatch int
	explicit := map[string]int{}
	for _, row := range index.Devices {
		name, ok := vendors.Resolve(row.Platform, capture.Capture{})
		if filter := os.Getenv("SWTELE_VENDOR"); filter != "" && filter != name {
			continue
		}
		if len(row.Outputs) == 0 {
			continue
		}
		d := byAddr[row.Mgmt]
		if !ok || d == nil {
			mismatch++
			continue
		}
		hasClock, hasNTP := false, false
		for _, out := range row.Outputs {
			if out.Status == "captured" {
				hasClock = hasClock || out.Kind == "clock"
				hasNTP = hasNTP || out.Kind == "ntp"
			}
		}
		if hasClock {
			clocks++
			if !d.Coverage.Status(swtele.DimClock).Complete() || !d.System.Clock.OK || d.System.Clock.V.Location() != time.UTC {
				mismatch++
			}
		}
		if !hasNTP {
			continue
		}
		ntp++
		status := d.System.NTP
		if !d.Coverage.Status(swtele.DimNTP).Complete() {
			mismatch++
		}
		if name == vendors.NXOS || name == vendors.Alteon {
			// These archived commands report peer selection or server statistics.
			if status.State != "" || len(status.Peers) == 0 {
				mismatch++
			}
			continue
		}
		switch status.State {
		case swtele.NTPSynchronized:
			explicit["synchronized"]++
		case swtele.NTPUnsynchronized:
			explicit["unsynchronized"]++
		case swtele.NTPDisabled:
			explicit["disabled_or_unconfigured"]++
		case "":
			explicit["not_explicit"]++
		default:
			explicit[string(status.State)]++
		}
	}
	if os.Getenv("SWTELE_VENDOR") == "" && !maps.Equal(explicit, index.Explicit) {
		mismatch++
	}
	t.Logf("time index clocks=%d ntp=%d explicit=%v mismatches=%d", clocks, ntp, explicit, mismatch)
	if mismatch != 0 || clocks == 0 || ntp == 0 {
		t.Fail()
	}
}
