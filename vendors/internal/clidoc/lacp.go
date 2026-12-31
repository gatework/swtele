package clidoc

import (
	"strconv"
	"strings"

	"github.com/gatework/swtele"
)

// LACPState decodes an explicit operational state octet. The activity and
// timeout letters in the adjacent flags column are not a state octet.
func LACPState(value string) (swtele.LACPFlags, bool) {
	if len(value) < 3 || len(value) > 4 || !strings.EqualFold(value[:2], "0x") {
		return "", false
	}
	bits, err := strconv.ParseUint(value[2:], 16, 8)
	if err != nil {
		return "", false
	}
	if bits == 0 {
		return swtele.LACPNone, true
	}
	var flags strings.Builder
	for i, letter := range "ABCDEFGH" {
		if bits&(1<<i) != 0 {
			flags.WriteRune(letter)
		}
	}
	return swtele.LACPFlags(flags.String()), true
}

// LACPMember matches detail only to a member of the named observed group.
func LACPMember(a *swtele.Aggregate, name string) *swtele.AggMember {
	if a == nil || a.Mode != swtele.AggLACP {
		return nil
	}
	key := swtele.InterfaceKey(name)
	for i := range a.Members {
		if swtele.InterfaceKey(a.Members[i].Port) == key {
			return &a.Members[i]
		}
	}
	return nil
}
