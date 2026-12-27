package clidoc

import (
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/swtele"
)

// ARPCells holds the shared fields of a decoded ARP row. A missing optional
// cell is distinct from an invalid value or an explicitly unresolved binding.
type ARPCells struct {
	IP, MAC, VLAN, Age string
	AgeUnit            time.Duration
}

// Entry rejects an invalid address, MAC, VLAN or elapsed count before the
// row is available to any topology, endpoint or path consumer.
func (c ARPCells) Entry() (swtele.ARPEntry, bool) {
	ip, err := netip.ParseAddr(c.IP)
	if err != nil || !ip.Is4() {
		return swtele.ARPEntry{}, false
	}
	e := swtele.ARPEntry{IP: ip}
	if strings.EqualFold(c.MAC, "incomplete") || strings.EqualFold(c.MAC, "(incomplete)") {
		e.Incomplete = true
	} else {
		e.MAC, err = swtele.ParseMAC(c.MAC)
		if err != nil || e.MAC.IsZero() {
			return swtele.ARPEntry{}, false
		}
	}
	if c.VLAN != "" && c.VLAN != "-" && c.VLAN != "--" {
		e.VLAN = Int(c.VLAN).Or(0)
		if e.VLAN < 1 || e.VLAN > 4094 {
			return swtele.ARPEntry{}, false
		}
	}
	if c.Age != "" && c.Age != "-" && c.Age != "--" {
		age := Uint(c.Age)
		if !age.OK || c.AgeUnit <= 0 || age.V > math.MaxInt64/uint64(c.AgeUnit) {
			return swtele.ARPEntry{}, false
		}
		e.Age = swtele.Some(time.Duration(age.V) * c.AgeUnit)
	}
	return e, true
}
