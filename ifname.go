package swtele

import (
	"regexp"
	"strings"
	"sync"

	"github.com/gatework/netops/iface"
)

// extraFamilies are interface families netops iface does not know yet:
// logical and management interfaces, and Comware abbreviations that
// collide with iface's prefixes. Each maps its spellings to one stem.
// TODO(netops): move into netops iface and drop this table.
var extraFamilies = []struct {
	re   *regexp.Regexp
	stem string
}{
	{regexp.MustCompile(`(?i)^(?:vlan-interface|vlanif|vlan|vl)\s*([0-9].*)$`), "vlan"},
	{regexp.MustCompile(`(?i)^(?:inloopback|inloop)\s*([0-9].*)$`), "inloopback"},
	{regexp.MustCompile(`(?i)^(?:loopback|loop|lo)\s*([0-9].*)$`), "loopback"},
	{regexp.MustCompile(`(?i)^(?:m-gigabitethernet|m-ge|mge)\s*([0-9].*)$`), "m-gigabitethernet"},
	{regexp.MustCompile(`(?i)^(?:smartrate-ethernet|sge)\s*([0-9].*)$`), "smartrate-ethernet"},
	{regexp.MustCompile(`(?i)^(?:register-tunnel|reg)\s*([0-9].*)$`), "register-tunnel"},
	{regexp.MustCompile(`(?i)^(?:null)\s*([0-9].*)$`), "null"},
}

// suffixes are annotations some commands append to a port name: Comware
// marks a LAG reference port "(R)" and chassis IRF ports "(MDC1)".
var suffix = regexp.MustCompile(`\((?:R|MDC\d+)\)$`)

// CleanName strips command annotations and surrounding space from an
// interface name.
func CleanName(name string) string {
	name = strings.TrimSpace(name)
	if !strings.HasSuffix(name, ")") {
		return name
	}
	return strings.TrimSpace(suffix.ReplaceAllString(name, ""))
}

// InterfaceKey returns the vendor-independent comparison key of an
// interface name: every spelling of one interface, abbreviated or long,
// maps to the same key.
func InterfaceKey(name string) string {
	if len(name) > 128 {
		return interfaceKey(name)
	}
	keyCache.RLock()
	key, found := keyCache.entries[name]
	keyCache.RUnlock()
	if found {
		return key
	}
	// A short port cell can be a substring of a multi-megabyte response.
	// Detach it before retaining either spelling or key in the cache.
	name = strings.Clone(name)
	key = interfaceKey(name)
	keyCache.Lock()
	if len(keyCache.entries) >= maxCachedNames {
		for old := range keyCache.entries {
			delete(keyCache.entries, old)
			break
		}
	}
	keyCache.entries[name] = key
	keyCache.Unlock()
	return key
}

// Bound retention across batches and long-running watch sessions.
const maxCachedNames = 64 * 1024

var keyCache = struct {
	sync.RWMutex
	entries map[string]string
}{entries: make(map[string]string)}

func interfaceKey(name string) string {
	name = CleanName(name)
	for _, f := range extraFamilies {
		if m := f.re.FindStringSubmatch(name); m != nil {
			return f.stem + strings.ToLower(m[1])
		}
	}
	return iface.Key(name)
}
