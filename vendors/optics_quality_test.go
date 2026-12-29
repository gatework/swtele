package vendors_test

import (
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

const (
	comwareDOM     = "GigabitEthernet1/0/1 transceiver diagnostic information:\n Current diagnostic parameters:\n"
	comwareSingle  = comwareDOM + " Temp.(C) Voltage(V) Bias(mA) RX power(dBm) TX power(dBm)\n"
	comwareReading = comwareSingle + " 29 3.3 5 -18 -1\n"
	nxDOM          = "Ethernet1/1\n  transceiver is present\n"
)

func TestInvalidOpticsRows(t *testing.T) {
	t.Parallel()
	const cmd = "display transceiver diagnosis interface"
	for _, tc := range []struct{ name, platform, command, body string }{
		{"bad current", vendors.Comware, cmd, comwareSingle + " 29 3.3 5 -18 bad"},
		{"bad module", vendors.Comware, cmd, comwareDOM + "[module] Temp.(C) Voltage(V)\n 29 NaN"},
		{"bad channel", vendors.Comware, cmd, comwareDOM + "[channel] Bias(mA) RX power(dBm) TX power(dBm)\n 3 5 -18 bad"},
		{"NXOS missing reading", vendors.NXOS, "show interface transceiver details", nxDOM + " Rx Power bad 5 dBm -14 dBm 2 dBm -10 dBm"},
		{"NXOS truncated", vendors.NXOS, "show interface transceiver details", nxDOM + " Rx Power -18 dBm 5 dBm -14 dBm"},
		{"IOS", vendors.IOS, "show interfaces transceiver detail", "  Receive Power\nGi1/1 4 -15 10 8 -8 -1..2"},
		{"PANOS", vendors.PANOS, "show transceiver all", " ethernet1/1 26 C 3 V 5 mA 0.5 mW 0..1 mW"},
		{"Hillstone", vendors.Hillstone, "show transceiver", "=== ethernet0/1 ===\nRx optical power: bad"},
		{"Hillstone range", vendors.Hillstone, "show transceiver", "=== ethernet0/1 ===\nRx optical power normal range: [-1..0, 1]"},
		{"Alteon", vendors.Alteon, "/info/transceiver", "1 25 3 5 -1 bad Test PN Rev SN Date"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := telemetryDevice(t, tc.platform, capture.Output{Command: tc.command, Raw: tc.body})
			if s := d.Coverage.Status(swtele.DimOptics); s != evidence.StatusPartial {
				t.Errorf("optics coverage = %s, want partial", s)
			}
			if s := d.Coverage.Status(swtele.DimOpticsInv); s != evidence.StatusNotRequested && s != evidence.StatusComplete {
				t.Errorf("unrelated inventory coverage = %s", s)
			}
			for _, i := range d.Interfaces.All() {
				if i.Optics == nil {
					continue
				}
				if !i.Optics.Temp.IsZero() || !i.Optics.Voltage.IsZero() || len(i.Optics.Lanes) != 0 {
					t.Errorf("stored fields from malformed row: %+v", i.Optics)
				}
			}
		})
	}
}

func TestComwareInvalidThresholds(t *testing.T) {
	t.Parallel()
	const base = comwareReading + "Alarm thresholds:\n High 75 3.8 9 1 1\n"
	for _, tail := range []string{
		" Low -3 2.8 1 -13",
		"Warning thresholds:\n Low -3 2.8 1 -13 bad",
		"User-set power thresholds:\n Low -13 -10 9",
	} {
		d := telemetryDevice(t, vendors.Comware, capture.Output{Command: "display transceiver diagnosis interface", Raw: base + tail})
		if d.Coverage.Status(swtele.DimOptics) != evidence.StatusPartial {
			t.Errorf("expected partial coverage for %q", tail)
		}
		x := d.Interfaces.Get("GE1/0/1").Optics
		if len(x.Lanes) != 1 || x.Lanes[0].RxPower != (swtele.Reading{Value: swtele.Some(-18.0), Th: swtele.Thresholds{HighAlarm: swtele.Some(1.0)}}) {
			t.Errorf("invalid row changed existing readings: %+v", x)
		}
	}
}

func TestComwareOptionalOptics(t *testing.T) {
	t.Parallel()
	d := telemetryDevice(t, vendors.Comware, capture.Output{Command: "display transceiver diagnosis interface", Raw: comwareSingle + " N/A -- - -18 0\nAlarm thresholds:\n Low NA NA NA -13 -10\nUser-set power thresholds:\n Low -14 N/A"})
	x := d.Interfaces.Get("GE1/0/1").Optics
	if !d.Coverage.Status(swtele.DimOptics).Complete() || x.Temp.Value.OK || x.Voltage.Value.OK || len(x.Lanes) != 1 {
		t.Fatalf("invalid optional readings: %+v", x)
	}
	l := x.Lanes[0]
	if l.Bias.Value.OK || l.TxPower.Value != swtele.Some(0.0) || l.RxPower.Th.LowAlarm != swtele.Some(-14.0) || l.TxPower.Th.LowAlarm != swtele.Some(-10.0) || l.RxPower.Level() != swtele.LevelAlarm {
		t.Errorf("invalid user limits: %+v", l)
	}
}
