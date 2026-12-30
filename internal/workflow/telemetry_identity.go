package workflow

import (
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// SiteKey groups observations without exporting user-provided site labels.
func SiteKey(site string) string {
	site = strings.ToLower(strings.TrimSpace(site))
	if site == "" {
		return "unknown"
	}
	return string(evidence.NewHasher("swtele/site/v1").String("site", site).Sum())
}

// PublicRole limits ordinary telemetry to canonical operational roles.
func PublicRole(role string) string {
	switch role = strings.ToLower(strings.TrimSpace(role)); role {
	case "core", "spine", "border", "gateway", "distribution", "aggregation", "leaf", "access", "edge", "lab", "test":
		return role
	default:
		return "unknown"
	}
}

// ValidSiteKey accepts only opaque site keys and the unassigned group.
func ValidSiteKey(key string) bool { return key == "unknown" || evidence.Digest(key).Valid() }

// PublicPort returns only recognized port names safe for telemetry drill-down.
func PublicPort(name string) string {
	if swtele.ValidPortName(name) {
		return name
	}
	return ""
}
