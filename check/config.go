package check

import (
	"fmt"
	"iter"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

type portDriftRule struct {
	id           assess.RuleID
	field, title string
}

// Only established alerts belong in the catalog. PVID is available for an
// explicit comparison without adding a new notification by default.
var portDriftRules = [...]portDriftRule{
	{"config.port_mode", "mode", "端口模式与配置不一致"},
	{"config.allowed_vlans", "allowed", "允许 VLAN 与配置不一致"},
	{"config.admin_state", "admin", "端口管理状态与配置不一致"},
	{"config.aggregate", "aggregate", "聚合归属与配置不一致"},
}

// PortDriftField reports the configuration field associated with a port rule.
func PortDriftField(id assess.RuleID) string {
	for _, r := range portDriftRules {
		if r.id == id {
			return r.field
		}
	}
	return ""
}

func configRules() []rule {
	req := dims(swtele.DimConfig, swtele.DimInterfaces)
	rules := []rule{
		assess.Check(assess.Meta{ID: "config.stale", Title: "配置备份过旧", Severity: assess.SeverityInfo, Category: assess.CategoryEvidence,
			Requires: dims(swtele.DimConfig), Params: []assess.Param{assess.Integer("days", 30)}}, configStale),
	}
	for _, rule := range portDriftRules {
		meta := assess.Meta{ID: rule.id, Title: rule.title, Severity: assess.SeverityMedium, Category: assess.CategoryDrift, Requires: rule.dimensions()}
		rules = append(rules, assess.Check(meta, rule.evaluate))
	}
	return append(rules,
		assess.Check(assess.Meta{ID: "stp.edge_unguarded", Title: "边缘端口未开启 BPDU 保护", Severity: assess.SeverityMedium, Category: assess.CategoryConfiguration, Requires: req}, edgeUnguarded),
		assess.Check(assess.Meta{ID: "stp.disabled", Title: "交换机未启用生成树", Severity: assess.SeverityHigh, Category: assess.CategoryConfiguration,
			Requires: dims(swtele.DimConfig)}, stpDisabled),
	)
}

// configured visits each unambiguous intent in interface order.
func configured(t *Target) iter.Seq2[*swtele.Interface, *swtele.PortConfig] {
	return func(yield func(*swtele.Interface, *swtele.PortConfig) bool) {
		index := t.Device.Config.PortIndex()
		for _, i := range t.Device.Interfaces.All() {
			if i.Kind != swtele.KindPhysical && i.Kind != swtele.KindAggregate {
				continue
			}
			if p := index[i.Key()]; p != nil && !yield(i, p) {
				return
			}
		}
	}
}

func (r portDriftRule) dimensions() []evidence.Dimension {
	if r.field == "aggregate" {
		return dims(swtele.DimConfig, swtele.DimInterfaces, swtele.DimAggregates)
	}
	return dims(swtele.DimConfig, swtele.DimInterfaces)
}

func (r portDriftRule) compare(t *Target, i *swtele.Interface, p *swtele.PortConfig) swtele.PortComparison {
	for _, fact := range t.Device.ComparePort(i, p, t.Device.Coverage, t.MaxSkew) {
		if fact.Field == r.field {
			return fact
		}
	}
	return swtele.PortComparison{Field: r.field, State: swtele.ComparisonUnknown}
}

func (r portDriftRule) evaluate(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	if !t.complete(t.Device, r.dimensions()...) {
		return nil
	}
	var out []assess.Finding
	for i, p := range configured(t) {
		fact := r.compare(t, i, p)
		if fact.State != swtele.ComparisonDrift {
			continue
		}
		f := finding(t, portSubject(t.Device, i.Name), r.title, fmt.Sprintf("运行态 %s，配置 %s", fact.Actual, fact.Expected))
		f.Expected, f.Actual = fact.Expected, fact.Actual
		out = append(out, f)
	}
	return out
}

func configStale(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	c := t.Device.Config
	if c == nil {
		return nil
	}
	age := t.Device.Observed.Sub(c.At)
	if c.At.IsZero() || age < time.Duration(in.Params.Integer("days"))*24*time.Hour {
		return nil
	}
	return []assess.Finding{finding(t, deviceSubject(t.Device), "配置备份过旧",
		fmt.Sprintf("配置备份于 %s，比运行态早 %d 天，漂移结论可能受配置变更影响", c.At.Format("2006-01-02"), int(age.Hours()/24)))}
}

// edgeUnguarded reports, once per device, the edge ports that neither a
// global nor a port BPDU protection covers.
func edgeUnguarded(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	if t.Device.Config == nil || t.Device.Config.BPDUProtection.Or(false) {
		return nil
	}
	var ports []string
	for i, p := range configured(t) {
		if p.Edge.Or(false) && !p.BPDUProtection.Or(false) {
			ports = append(ports, i.Name)
		}
	}
	if len(ports) == 0 {
		return nil
	}
	f := finding(t, deviceSubject(t.Device), "边缘端口未开启 BPDU 保护",
		fmt.Sprintf("%d 个边缘端口未受 BPDU 保护（如 %s），接入非法交换机时可能引发环路或根桥抢占", len(ports), strings.Join(ports[:min(3, len(ports))], "、")),
		field("ports", len(ports)))
	for _, port := range ports {
		f.Fields = append(f.Fields, field("edge_port", port))
	}
	f.Remediation = &assess.Remediation{Summary: "全局开启 BPDU 保护", Commands: []string{"stp bpdu-protection", "spanning-tree port type edge bpduguard default"}}
	return []assess.Finding{f}
}

func stpDisabled(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	if t.Device.Config == nil {
		return nil
	}
	if en, ok := t.Device.Config.STPEnabled.Get(); !ok || en {
		return nil
	}
	return []assess.Finding{finding(t, deviceSubject(t.Device), "未启用生成树", "配置 undo stp global enable，二层环路无保护")}
}
