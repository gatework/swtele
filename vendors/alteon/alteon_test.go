package alteon_test

import (
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele/vendors/alteon"
)

func TestDecodeWrappedVLANs(t *testing.T) {
	t.Parallel()
	const body = `1 1 y n 1 0 uplink 10 12
                         20 11
2 2 n n 1 0 empty
3 3 y n 1 0 other 100
`
	c := capture.Capture{Outputs: []capture.Output{{Command: "/info/port", Raw: body}}}
	d, err := alteon.Decode(t.Context(), device.Device{}, c, alteon.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, want string }{{"1", "10-12,20"}, {"2", ""}, {"3", "100"}} {
		p := d.Interfaces.Get(tc.name)
		if p == nil || p.Switching == nil || p.Switching.Allowed == nil || p.Switching.Allowed.Compact() != tc.want {
			t.Fatalf("port %s = %+v, want known VLANs %q", tc.name, p, tc.want)
		}
	}
}
