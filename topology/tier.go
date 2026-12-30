package topology

import (
	"cmp"
	"strings"

	"github.com/gatework/swtele"
)

// Tier returns the inventory layer, from access (1) to core (3), or zero if unknown.
func Tier(d *swtele.Device) int {
	if d != nil {
		switch strings.ToLower(strings.TrimSpace(d.Identity.Role)) {
		case "access", "edge":
			return 1
		case "distribution", "aggregation", "leaf":
			return 2
		case "core", "spine", "border", "gateway":
			return 3
		}
	}
	return 0
}

// CompareTier compares inventory roles from access to core. Equal or unknown
// roles give no evidence of a direction between the devices.
func CompareTier(a, b *swtele.Device) int {
	left, right := Tier(a), Tier(b)
	if left == 0 || right == 0 {
		return 0
	}
	return cmp.Compare(left, right)
}
