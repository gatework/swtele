package priority

import (
	"fmt"
	"strings"

	"github.com/gatework/swtele"
)

// Policy maps inventory roles and exact scope overrides to importance.
type Policy struct {
	Roles     map[string]string `json:"roles,omitempty" yaml:"roles"`
	Overrides []Override        `json:"overrides,omitempty" yaml:"overrides"`
}

// Override records the operator's declared importance and optional context.
// Service names and purpose descriptions stay out of notification reasons.
type Override struct {
	Match      Match  `json:"match" yaml:"match"`
	Importance string `json:"importance" yaml:"importance"`
	Service    string `json:"service,omitempty" yaml:"service"`
	Purpose    string `json:"purpose,omitempty" yaml:"purpose"`
}

// Match selects a site, a device, or a port on one device.
type Match struct {
	Site   string `json:"site,omitempty" yaml:"site"`
	Device string `json:"device,omitempty" yaml:"device"`
	Port   string `json:"port,omitempty" yaml:"port"`
}

const (
	critical = "critical"
	high     = "high"
	normal   = "normal"
	low      = "low"
)

func validImportance(v string) bool {
	return v == critical || v == high || v == normal || v == low
}

func fold(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func (m Match) key() Match {
	return Match{Site: fold(m.Site), Device: fold(m.Device), Port: swtele.InterfaceKey(m.Port)}
}

// Validate rejects conflicting selectors even when port spellings differ.
func (p Policy) Validate() error {
	roles := make(map[string]string, len(p.Roles))
	for name, importance := range p.Roles {
		k := fold(name)
		if k == "" || !validImportance(importance) {
			return fmt.Errorf("priority: invalid role or importance for %q", name)
		}
		if v, ok := roles[k]; ok && v != importance {
			return fmt.Errorf("priority: conflicting importance for role %q", name)
		}
		roles[k] = importance
	}
	selectors := make(map[Match]int, len(p.Overrides))
	for i, o := range p.Overrides {
		m := o.Match.key()
		if (m.Device == "") == (m.Site == "") || m.Device == "" && m.Port != "" ||
			o.Match.Port != "" && m.Port == "" || strings.ContainsAny(m.Device+m.Site+m.Port, "*?[]") {
			return fmt.Errorf("priority: override %d requires one site, device or device and port", i+1)
		}
		if !validImportance(o.Importance) {
			return fmt.Errorf("priority: invalid importance for override %d", i+1)
		}
		if prev, ok := selectors[m]; ok {
			return fmt.Errorf("priority: duplicate match in overrides %d and %d", prev+1, i+1)
		}
		selectors[m] = i
	}
	return nil
}

type policyIndex struct {
	roles     map[string]string
	overrides map[Match]string
}

func indexPolicy(p Policy) policyIndex {
	idx := policyIndex{
		roles: map[string]string{
			"core": critical, "spine": critical, "border": critical, "gateway": critical,
			"distribution": high, "aggregation": high, "leaf": high,
			"access": normal, "edge": normal, "lab": low, "test": low,
		},
		overrides: make(map[Match]string, len(p.Overrides)),
	}
	for role, importance := range p.Roles {
		idx.roles[fold(role)] = importance
	}
	for _, o := range p.Overrides {
		idx.overrides[o.Match.key()] = o.Importance
	}
	return idx
}

func (p policyIndex) exact(d *swtele.Device, key string) string {
	if len(p.overrides) != 0 {
		for _, id := range [...]string{d.Identity.ID, d.Identity.Mgmt.String(), d.Name()} {
			if v := p.overrides[Match{Device: fold(id), Port: key}]; id != "" && v != "" {
				return v
			}
		}
	}
	return ""
}

// Only a port-specific declaration can override ordinary access usage.
func (p policyIndex) importantPort(d *swtele.Device, key string) bool {
	if key == "" {
		return false
	}
	value := p.exact(d, key)
	return value == high || value == critical
}

func (p policyIndex) importance(d *swtele.Device, key string, infra bool) (value, reason string) {
	if key != "" {
		if v := p.exact(d, key); v != "" {
			return v, "采用端口重要性策略"
		}
	}
	if v := p.exact(d, ""); v != "" {
		return v, "采用设备重要性策略"
	}
	if v := p.overrides[Match{Site: fold(d.Identity.Site)}]; v != "" {
		return v, "采用站点重要性策略"
	}
	if v := d.Identity.Labels["importance"]; validImportance(v) {
		return v, "采用清单重要性标签"
	}
	if v := p.roles[fold(d.Identity.Role)]; v != "" {
		return v, "采用清单设备角色 " + d.Identity.Role
	}
	if infra {
		return high, "根据拓扑识别为基础设施链路"
	}
	return normal, "设备角色未知，按普通设备评估"
}

// CompareImportance orders otherwise equally urgent issues by the effective
// policy. A missing value (e.g. a historical decision) carries no preference.
func CompareImportance(a, b string) int {
	weight := func(v string) int {
		switch v {
		case critical:
			return 0
		case high:
			return 1
		case low:
			return 3
		default:
			return 2
		}
	}
	return weight(a) - weight(b)
}
