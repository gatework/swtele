package cli

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func TestAtomicEvidenceRoundTrip(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	var duty workflow.DutyReport
	l.run(t, 0, &duty, "duty", "--detail", "--batch", batch)
	if len(duty.Items) != 1 || len(duty.Items[0].Measurements) != 1 {
		t.Fatalf("missing evidence %+v", duty)
	}
	item := duty.Items[0]
	var ports []observedPort
	l.run(t, 0, &ports, "port", item.Mgmt, "--port", item.Port, "--batch", batch)
	if len(ports) != 1 || ports[0].DeviceKey == "" || ports[0].DeviceKey != item.DeviceKey || len(ports[0].Observations) != 2 {
		t.Fatalf("observations %+v", ports)
	}
	for _, args := range [][]string{{"errors", "--batch", batch}, {"errors", "--kind", "crc", "--batch", batch}} {
		var faults []observedPort
		l.run(t, 0, &faults, args...)
		if len(faults) != 1 || faults[0].DeviceKey != item.DeviceKey || !reflect.DeepEqual(faults[0].Observations, ports[0].Observations) {
			t.Fatalf("%v: inconsistent error evidence %+v", args, faults)
		}
	}
	var got workflow.Measurement
	args := []string{"measurement", "edge", "--batch", batch, "--metric", "crc", "--port", "GE1/0/1", "--compare", duty.Previous, "--device-key", item.DeviceKey}
	l.run(t, 0, &got, args...)
	if got.Delta == nil || *got.Delta != 31 || got.ElapsedSeconds != 60 || got.Previous == nil || got.Previous.Counter == nil || *got.Previous.Counter != 0 || got.Current.Batch != batch || got.Current.Dimension != swtele.DimCounters {
		t.Fatalf("comparison %+v", got)
	}
	if !reflect.DeepEqual(item.Measurements[0], got) || ports[0].Observations[1] != got.Current.ObservationRef {
		t.Fatalf("measurements differ: duty=%+v port=%+v direct=%+v", item.Measurements, ports[0], got)
	}
	text := diagnosticCLI(t, l.home, 0, args...)
	if !strings.Contains(text, "增长 31") || !strings.Contains(text, batch) || !strings.Contains(text, duty.Previous) {
		t.Fatal(text)
	}
}

func TestAtomicMeasurementsWithGaps(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := l.save(t, counterSwitch(at, 77))
	newer := l.save(t, counterSwitch(at.Add(time.Minute), 0))
	args := []string{"measurement", "192.0.2.1", "--port", "GE1/0/1", "--metric", "crc", "--compare", b}
	var m workflow.Measurement
	l.run(t, 1, &m, args...)
	if !m.Reset || m.Delta != nil || m.Current.Batch != newer || m.Current.Counter == nil || *m.Current.Counter != 0 {
		t.Fatalf("reset %+v", m)
	}
	var missing workflow.Measurement
	l.run(t, 1, &missing, "measurement", "192.0.2.1", "--port", "GE1/0/1", "--metric", "errors")
	if missing.Current.Counter != nil || missing.Status != "incomplete" || len(missing.Gaps) == 0 {
		t.Fatalf("missing %+v", missing)
	}
	diagnosticCLI(t, l.home, ExitUsage, "measurement", "edge", "--metric", "crc", "--port", "GE1/0/1", "--compare", newer, "--batch", b)
}

func TestAtomicTargetAndLimits(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	d := counterSwitch(time.Now().UTC(), 0)
	other := counterSwitch(d.Observed, 1)
	other.Identity.Mgmt = netip.MustParseAddr("192.0.2.2")
	l.save(t, d, other)
	for _, args := range [][]string{
		{"measurement", "edge", "--metric", "crc"},
		{"measurement", "edge", "--metric", "cpu", "--port", "GE1/0/1"},
		{"measurement", "edge", "--metric", "missing"},
		{"dependencies", "edge", "--direction", "all"},
		{"impact", "edge", "--depth", "4"},
		{"redundancy", "edge", "--offset", "1"},
		{"impact", "edge", "--limit", "101"},
		{"impact", "edge", "--offset", "-1"},
		{"dependencies", "edge", "--port", "GE*"},
	} {
		diagnosticCLI(t, l.home, ExitUsage, args...)
	}
	for code, args := range map[string][]string{
		"ambiguous_device": {"dependencies", "edge"},
		"target_changed":   {"impact", "192.0.2.1", "--device-key", swtele.ObservationKey(other.Identity)},
	} {
		raw := diagnosticCLI(t, l.home, ExitUsage, append(args, "--json")...)
		var out struct{ Issues []struct{ Code string } }
		if err := json.Unmarshal([]byte(raw), &out); err != nil || len(out.Issues) == 0 || out.Issues[0].Code != code {
			t.Fatalf("want %s got %s", code, raw)
		}
	}
}

func TestAtomicKeyOnlyCLI(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first := l.save(t, counterSwitch(at, 3))
	d := counterSwitch(at.Add(time.Minute), 17)
	d.Identity.Name = "PRIVATE_NAME"
	batch := l.save(t, d)
	key := swtele.ObservationKey(d.Identity)
	args := []string{"measurement", "--metric", "crc", "--port", "GE1/0/1", "--compare", first, "--device-key", key, "--batch", batch}
	text := diagnosticCLI(t, l.home, 0, args...)
	if !strings.Contains(text, key) || !strings.Contains(text, "增长 14") || strings.Contains(text, "192.0.2.") || strings.Contains(text, "PRIVATE") {
		t.Fatalf("unsafe or incomplete text: %s", text)
	}
	raw := diagnosticCLI(t, l.home, 0, append(args, "--json")...)
	var out struct {
		Result workflow.Measurement
	}
	if json.Unmarshal([]byte(raw), &out) != nil || out.Result.Previous == nil || out.Result.Previous.DeviceKey != key || out.Result.Current.DeviceKey != key || out.Result.Delta == nil || *out.Result.Delta != 14 {
		t.Fatal(raw)
	}
	for _, forbidden := range []string{"192.0.2.", "PRIVATE", `"mgmt"`, `"environment"`} {
		if strings.Contains(raw, forbidden) {
			t.Fatal(raw)
		}
	}
	for _, invalid := range [][]string{
		{"dependencies"}, {"dependencies", "--device-key", key}, {"dependencies", "--batch", batch},
		{"dependencies", "--device-key", key, "--batch", batch, "--port", "192.0.2.1"},
		{"measurement", "--device-key", key, "--batch", batch, "--port", "PRIVATE", "--metric", "crc"},
		{"dependencies", "edge", "--target", "other"},
		{"impact", "--device-key", key, "--target=", "--batch", batch},
	} {
		got := diagnosticCLI(t, l.home, ExitUsage, append(invalid, "--json")...)
		if strings.Contains(got, "PRIVATE") || strings.Contains(got, "192.0.2.") {
			t.Fatal(got)
		}
	}
}

func TestAtomicPrivateEndpoint(t *testing.T) {
	t.Parallel()
	end := workflow.NetworkEnd{Role: "PRIVATE"}
	end.Mgmt, end.Port, end.CollectionID = "192.0.2.1", "PRIVATE", "PRIVATE VALUE"
	publicEnd(&end)
	if end.Port != "" || end.Role != "unknown" || end.Mgmt != "" || end.CollectionID != "" {
		t.Fatalf("leaking endpoint: %+v", end)
	}
}

func TestAtomicKeyMissDoesNotFallBack(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	key := strings.Repeat("a", 64)
	for _, tc := range []struct {
		args []string
		code string
	}{
		{[]string{"measurement", "--metric", "cpu", "--batch", batch}, "device_unavailable"},
		{[]string{"dependencies", "--batch", batch}, "device_unavailable"},
		{[]string{"impact", "--batch", "PRIVATE_INCORRECT_BATCH"}, "batch_unavailable"},
	} {
		raw := diagnosticCLI(t, l.home, ExitError, append(tc.args, "--device-key", key, "--json")...)
		if !strings.Contains(raw, tc.code) || !strings.Contains(raw, `"result":null`) || !strings.Contains(raw, `"next_actions":[]`) ||
			strings.Contains(raw, "192.0.2.") || strings.Contains(raw, "PRIVATE") || strings.Contains(raw, key) {
			t.Fatal(raw)
		}
	}
}
