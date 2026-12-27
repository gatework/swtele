package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestSoftwareDetailPinned(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 10, 20, 30, 0, time.UTC)
	settings := filepath.Join(l.home, "settings.yml")
	if err := os.WriteFile(settings, []byte("lifecycle: lifecycle.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.home, "lifecycle.yml"), []byte("rules:\n  - {name: lab, target: '2.0'}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	makeDevice := func(ip string) *swtele.Device {
		return swtele.New(device.Device{ID: ip, Name: ip, Mgmt: netip.MustParseAddr(ip), Platform: "h3c", Version: "2.0"}, at.Add(time.Hour))
	}
	current := makeDevice("192.0.2.1")
	current.System.Version, current.System.Uptime = "2.0", swtele.Some(time.Duration(0))
	current.Collect(swtele.DimVersion, at)
	current.Observe(swtele.DimVersion, evidence.StatusComplete)
	legacy := makeDevice("192.0.2.2")
	legacy.System.Version, legacy.System.Uptime = "configuration-only", swtele.Some(time.Hour)
	legacy.Observe(swtele.DimSystem, evidence.StatusComplete)
	legacy.Collect(swtele.DimSystem, at)
	saved, err := l.store.Publish(t.Context(), "", ledger.Manifest{At: current.Observed, LifecyclePolicy: []byte("rules:\n  - {name: lab, target: '2.0'}\n")}, []*swtele.Device{current, legacy}, nil)
	if err != nil {
		t.Fatal(err)
	}
	batch := saved.Batch
	// The publication remains reproducible after the active policy is retired.
	if err := os.Remove(filepath.Join(l.home, "lifecycle.yml")); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	args := []string{"assets", "software", "--detail", "--batch", batch, "--settings", settings, "--json"}
	if code := Run(t.Context(), args, Env{Home: l.home, Stdout: &out, Stderr: &diag}); code != 0 {
		t.Fatalf("exit %d: %s", code, &diag)
	}
	var doc struct {
		Schema, Operation string
		ResultVersion     int `json:"result_version"`
		Result            []struct {
			Device, Version, Coverage, Compliance string
			Uptime                                json.RawMessage `json:"uptime_seconds"`
			At                                    time.Time       `json:"observed_at"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != "gatework.operation.v2" || doc.Operation != "swtele.assets.software.detail" || doc.ResultVersion != 1 || len(doc.Result) != 2 {
		t.Fatal(doc.Schema, len(doc.Result))
	}
	a, b := doc.Result[0], doc.Result[1]
	if a.Version != "2.0" || string(a.Uptime) != "0" || !a.At.Equal(at) || a.Compliance != "compliant" || a.Coverage != "complete" ||
		b.Version != "" || string(b.Uptime) != "null" || !b.At.IsZero() || b.Compliance != "unknown" || b.Coverage != "not_requested" {
		t.Fatalf("version observations %+v", doc.Result)
	}
	if s := uptimeText(3*time.Hour + 2*time.Second); s != "03:00:02" {
		t.Fatal(s)
	}
	if compareUptime("10 天 00:00:00", "2 天 23:59:59") <= 0 || compareUptime("22:00:00", "1 天 00:00:00") >= 0 {
		t.Fatal("expected chronological uptime order")
	}
	out.Reset()
	if code := Run(t.Context(), []string{"device", "192.0.2.1", "--batch", batch, "--settings", settings}, Env{Home: l.home, Stdout: &out, Stderr: &diag}); code != 0 || !strings.Contains(out.String(), "已运行 00:00:00") {
		t.Fatalf("device: exit %d: %s", code, &out)
	}
}

func TestSoftwareDetailAcquisitionGaps(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	hosts := []string{"192.0.2.1", "192.0.2.2"}
	var devices []*swtele.Device
	for _, host := range hosts {
		d := swtele.New(device.Device{ID: host, Mgmt: netip.MustParseAddr(host), Platform: "h3c"}, at)
		d.System.Version, d.System.Uptime = "1.0", swtele.Some(time.Hour)
		d.Observe(swtele.DimVersion, evidence.StatusComplete)
		d.Collect(swtele.DimVersion, at)
		devices = append(devices, d)
	}
	parent := l.save(t, devices...)
	d := *devices[1]
	d.System.Version = "2.0"
	d.Observed = at.Add(time.Hour)
	d.Collected = map[evidence.Dimension]time.Time{swtele.DimVersion: d.Observed}
	dims := []evidence.Dimension{swtele.DimVersion}
	failed := cache.DimensionReceipt{Dimension: swtele.DimVersion, Status: evidence.StatusFailed, Source: cache.SourceUnavailable}
	rc := cache.Receipt{Device: devices[0].Identity, Failure: failure.CodeTimeout, Source: cache.SourceUnavailable, Dimensions: []cache.DimensionReceipt{failed}}
	refreshed := &ledger.Refreshed{Hosts: hosts, Failed: hosts[:1], Dims: dims}
	next, err := l.store.Publish(t.Context(), parent, ledger.Manifest{
		At: d.Observed, Parent: parent, Failed: hosts[:1], Refreshed: refreshed, Receipts: []cache.Receipt{rc},
	}, []*swtele.Device{&d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var rows []softwareDetail
	l.run(t, 1, &rows, "assets", "software", "--detail", "--batch", next.Batch)
	if len(rows) != 2 || rows[0].Coverage != evidence.StatusFailed || rows[0].Version != "" || rows[0].UptimeSeconds.OK || !rows[0].ObservedAt.IsZero() || rows[1].Version != "2.0" {
		t.Fatalf("derived round: %+v", rows)
	}
}
