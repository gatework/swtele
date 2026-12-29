package comware_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/comware"
)

func TestDecodeHybridVLANs(t *testing.T) {
	t.Parallel()
	const body = `GigabitEthernet1/0/1
Port link-type: Hybrid
 Tagged VLANs: 10-12
               21
 Untagged VLANs: 1(default vlan), 20
GigabitEthernet1/0/2
Port link-type: Trunk
 VLAN permitted: None
GigabitEthernet1/0/3
Port link-type: Trunk
 VLAN Passing: 10
GigabitEthernet1/0/4
Port link-type: Trunk
 VLAN permitted: 10-12
 Tagged VLANs: 10-12
 Untagged VLANs: 20
GigabitEthernet1/0/5
Port link-type: Hybrid
 Untagged VLANs: 20
 Tagged VLANs: 10-12
 VLAN Permitted: None
GigabitEthernet1/0/6
Port link-type: Hybrid
 Untagged VLANs: 20
GigabitEthernet1/0/7
Port link-type: Hybrid
 Tagged VLANs: 10-12
`
	c := capture.Capture{Outputs: []capture.Output{out("display interface", body)}}
	d, err := comware.Decode(t.Context(), device.Device{}, c, comware.Options{})
	if err != nil {
		t.Fatal(err)
	}
	switching := func(name string) *swtele.Switchport {
		t.Helper()
		i := d.Interfaces.Get(name)
		if i == nil || i.Switching == nil {
			t.Fatalf("missing switchport %s", name)
		}
		return i.Switching
	}
	port := switching("GE1/0/1")
	if port.Allowed == nil || port.Allowed.Compact() != "1,10-12,20-21" || port.Untagged == nil || port.Untagged.Compact() != "1,20" {
		t.Errorf("hybrid VLANs = %+v", port)
	}
	if got := switching("GE1/0/2").Allowed; got == nil || !got.IsEmpty() {
		t.Errorf("explicit None = %v, want known empty set", got)
	}
	if got := switching("GE1/0/3").Allowed; got != nil {
		t.Errorf("passing VLANs gave permitted set %v", got)
	}
	for _, tc := range []struct{ name, allowed string }{
		{"GE1/0/4", "10-12"},
		{"GE1/0/5", ""},
		{"GE1/0/6", "20"},
	} {
		p := switching(tc.name)
		if p.Allowed == nil || p.Allowed.Compact() != tc.allowed {
			t.Errorf("%s allowed = %v, want %q", tc.name, p.Allowed, tc.allowed)
		}
		if p.Untagged == nil || p.Untagged.Compact() != "20" || p.Allowed == p.Untagged {
			t.Errorf("%s untagged = %v, want independent set containing 20", tc.name, p.Untagged)
		}
	}
	if p := switching("GE1/0/7"); p.Allowed == nil || p.Allowed.Compact() != "10-12" || p.Untagged != nil {
		t.Errorf("tagged VLANs only = %+v", p)
	}
}

func TestCounterClearUsesInterfaceClock(t *testing.T) {
	t.Parallel()
	const marker = "Last clearing of counters: 23:59:55 Thu 01/01/2026\n"
	const clock = "Current system time:2026-01-02 00:00:05 beijing+08:00:00\n"
	for _, tc := range []struct {
		name, body string
		age        swtele.Opt[time.Duration]
		never      bool
		loc        *time.Location
	}{
		{name: "absolute", body: marker + clock, age: swtele.Some(10 * time.Second)},
		{name: "zero", body: clock + "Last clearing of counters: 00:00:05 Fri 01/02/2026\n", age: swtele.Some(time.Duration(0))},
		{name: "configured zone", body: marker + "Current system time:2026-01-02 00:00:05 UTC\n", loc: time.UTC, age: swtele.Some(10 * time.Second)},
		{name: "zone conflict", body: marker + "Current system time:2026-01-02 00:00:05 UTC\n"},
		{name: "relative", body: "Last clearing of counters: 00:03:00\n", age: swtele.Some(3 * time.Minute)},
		{name: "never", body: "Last clearing of counters: Never\n", never: true},
		{name: "missing", body: marker + "GigabitEthernet1/0/2\n" + clock},
		{name: "future", body: clock + "Last clearing of counters: 00:00:06 Fri 01/02/2026\n"},
		{name: "weekday", body: clock + "Last clearing of counters: 23:59:55 Fri 01/01/2026\n"},
		{name: "invalid", body: marker + "Current system time:unavailable\n"},
		{name: "duplicate clock", body: marker + clock + clock},
		{name: "duplicate clear", body: marker + marker + clock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := capture.Capture{Outputs: []capture.Output{out("display interface", "GigabitEthernet1/0/1\nCurrent state: UP\n"+tc.body)}}
			d, err := comware.Decode(t.Context(), device.Device{}, c, comware.Options{Location: tc.loc})
			if err != nil {
				t.Fatal(err)
			}
			want := evidence.StatusPartial
			if tc.never || tc.age.OK {
				want = evidence.StatusComplete
			}
			got := d.Interfaces.Get("GE1/0/1").Counters
			if !d.Coverage.Complete(swtele.DimInterfaces) || d.Coverage.Status(swtele.DimCounters) != want || got.SinceClear != tc.age || got.NeverCleared != tc.never {
				t.Fatalf("coverage=%v since=%v never=%v", d.Coverage, got.SinceClear, got.NeverCleared)
			}
		})
	}
}
