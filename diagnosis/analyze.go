package diagnosis

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// Sample binds an observation to the dimensions actually measured in this
// round. Previous must carry its own round's coverage. A nil profile means
// capabilities are unknown, not that the device lacks every measurement.
type Sample struct {
	Device   *swtele.Device
	Previous *swtele.Device
	Coverage evidence.Coverage
	Profile  []evidence.Dimension
	Port     string
}

// Analyze interprets only the requested subjects. A silence controls delivery,
// never the evidence shown to a user investigating that subject.
func Analyze(req Request, samples []Sample, issues []Issue) Report {
	r := Report{Checks: []CheckResult{}, Issues: []Issue{}}
	scope := make(map[string]map[string]bool)
	dims := req.Dimensions()
	for _, s := range samples {
		if s.Device == nil {
			continue
		}
		host := s.Device.Identity.Mgmt.String()
		if scope[host] == nil {
			scope[host] = map[string]bool{}
		}
		ports := scope[host]
		ports[swtele.InterfaceKey(s.Port)] = true
		if p := s.Device.Interfaces.Get(s.Port); p != nil && p.Aggregate != "" && s.Coverage.Complete(swtele.DimAggregates) {
			ports[swtele.InterfaceKey(p.Aggregate)] = true
		}
		for _, dim := range dims {
			r.Checks = append(r.Checks, s.check(dim)...)
		}
	}
	for _, issue := range issues {
		ports := scope[management(issue)]
		if ports == nil || (issue.Rank.Port != "" && !ports[""] && !ports[swtele.InterfaceKey(issue.Rank.Port)]) {
			continue
		}
		issue.Finding.Remediation = nil
		issue.Finding.Verify = nil
		r.Issues = append(r.Issues, issue)
	}
	slices.SortStableFunc(r.Issues, func(a, b Issue) int {
		return cmp.Or(cmp.Compare(a.Rank.Priority, b.Rank.Priority),
			cmp.Compare(relevance(a, req.Symptom), relevance(b, req.Symptom)),
			cmp.Compare(b.Finding.Severity, a.Finding.Severity),
			cmp.Compare(management(a), management(b)), cmp.Compare(a.Finding.Rule, b.Finding.Rule),
			cmp.Compare(a.Rank.Port, b.Rank.Port), cmp.Compare(a.Key, b.Key))
	})
	r.Hypotheses = explanations(r)
	return r
}

// WithMotion incorporates verified endpoint evidence without changing the
// operational priority of independent equipment failures.
func (r Report) WithMotion(check CheckResult) Report {
	check.Code = "attachment_changed"
	r.Checks = append(r.Checks, check)
	r.Hypotheses = explanations(r)
	return r
}

func management(i Issue) string {
	for _, f := range i.Finding.Fields {
		if f.Key == "mgmt" {
			return f.Value
		}
	}
	return ""
}

func relevance(i Issue, symptom string) int {
	prefix, _, _ := strings.Cut(string(i.Finding.Rule), ".")
	switch symptom {
	case "offline":
		if prefix == "link" || prefix == "lag" || prefix == "stp" || prefix == "routing" {
			return 0
		}
	case "slow":
		if prefix == "capacity" || i.Finding.Rule == "counters.discard_growth" || i.Finding.Rule == "link.half_duplex" {
			return 0
		}
		if i.Finding.Rule == "counters.error_growth" || prefix == "optics" {
			return 1
		}
	case "loss":
		if i.Finding.Rule == "counters.error_growth" || i.Finding.Rule == "counters.discard_growth" || prefix == "optics" || i.Finding.Rule == "link.mtu_mismatch" {
			return 0
		}
	case "intermittent":
		if prefix == "flap" || prefix == "optics" || prefix == "logs" {
			return 0
		}
	}
	return 2
}

func explanations(report Report) []Hypothesis {
	var out []Hypothesis
	type identity struct{ code, mgmt, port string }
	seen := map[identity]bool{}
	add := func(h Hypothesis, ref EvidenceRef, title, detail string) {
		key := identity{h.Code, ref.Mgmt, swtele.InterfaceKey(ref.Port)}
		if seen[key] {
			return
		}
		seen[key] = true
		h.Support = strings.TrimSpace(strings.Join([]string{ref.Mgmt, ref.Port, title, detail}, " "))
		h.SupportRef = ref
		h.CounterRefs = counterEvidence(ref, report.Checks)
		out = append(out, h)
	}
	for _, i := range report.Issues {
		if i.Finding.Rule == "counters.error_history" || i.Finding.Rule == "optics.swapped" {
			continue // Cumulative history and module changes alone establish no active cause.
		}
		add(explain(string(i.Finding.Rule)), i.reference(), i.Finding.Title, i.Finding.Detail)
		if len(out) == 3 {
			return out
		}
	}
	for _, c := range report.Checks {
		if c.State != Abnormal {
			continue
		}
		var h Hypothesis
		switch c.Dimension {
		case swtele.DimInterfaces:
			h = explain("link.down")
		case swtele.DimMAC:
			h = Hypothesis{Code: "attachment_changed", Cause: "终端接入点迁移或 MAC 漂移", Counterevidence: "计划迁移和合法漫游也会改变学习口", Verify: "对齐接入口变化与报障时间，核实漫游、环路及重复接入"}
		case swtele.DimVersion:
			h = Hypothesis{Code: "uptime_decreased", Cause: "设备可能重启或发生主备切换", Counterevidence: "运行时长变化也可能由主控切换导致", Verify: "比对重启日志、堆叠状态与用户中断时间"}
		default:
			continue
		}
		add(h, c.reference(), c.Name, c.Detail)
		if len(out) == 3 {
			break
		}
	}
	return out
}

func explain(rule string) Hypothesis {
	prefix, _, _ := strings.Cut(rule, ".")
	switch {
	case prefix == "config" && rule != "config.stale":
		return Hypothesis{Code: "port_config_drift", Cause: "端口配置与运行态存在偏差", Counterevidence: "采样间隔内的维护或设备尚未收敛也会产生偏差", Verify: "核对同一端口的配置变更、实际状态和故障时间，确认业务是否受影响"}
	case rule == "link.half_duplex" || rule == "link.speed_mismatch":
		return Hypothesis{Code: "negotiation", Cause: "链路协商或双工异常", Counterevidence: "低速链路也可能按计划配置", Verify: "核对两端协商结果、实际速率与错误增量"}
	case rule == "link.pvid_mismatch" || rule == "link.allowed_vlans":
		return Hypothesis{Code: "vlan_continuity", Cause: "业务 VLAN 转发可能不连续", Counterevidence: "两端 VLAN 差异可能与本次业务无关", Verify: "核对终端 VLAN、两端 PVID、放行列表和 STP 状态"}
	case rule == "link.mtu_mismatch":
		return Hypothesis{Code: "mtu_mismatch", Cause: "路径 MTU 不一致", Counterevidence: "小报文可能正常通过", Verify: "核对全路径 MTU 和超长帧计数增量"}
	case rule == "link.one_way":
		return Hypothesis{Code: "asymmetric_adjacency", Cause: "邻接证据不对称", Counterevidence: "单向启用邻居发现也会产生相同现象", Verify: "核对两侧 LLDP 或 CDP 配置和双向收发计数"}
	case rule == "lag.single_member" || rule == "lag.same_member":
		return Hypothesis{Code: "aggregation_redundancy", Cause: "聚合冗余不足", Counterevidence: "现有成员仍可能正常转发", Verify: "核对聚合选中成员、容量及物理分布"}
	case prefix == "link" || prefix == "lag":
		return Hypothesis{Code: "link_interruption", Cause: "链路或聚合成员中断", Counterevidence: "备用路径可能仍在转发，接入口也可能按计划停用", Verify: "核对对端管理状态、聚合选中成员与备用路径"}
	case rule == "counters.discard_growth" || prefix == "capacity":
		return Hypothesis{Code: "queue_pressure", Cause: "出口容量或队列压力", Counterevidence: "限速策略也会产生丢弃，低平均利用率不能排除突发", Verify: "核对同一时间窗出口队列、速率和限速策略"}
	case rule == "counters.error_growth" || prefix == "optics":
		return Hypothesis{Code: "physical_link", Cause: "物理链路质量下降", Counterevidence: "错包也可能来自帧长或协商不一致", Verify: "对照两端光功率、CRC 增量、速率和 MTU"}
	case prefix == "flap" || prefix == "logs":
		return Hypothesis{Code: "intermittent_link", Cause: "链路或邻居间歇性中断", Counterevidence: "计划维护或设备重启也会触发状态变化", Verify: "对齐两端事件时间、设备运行时长和维护窗口"}
	case prefix == "stack":
		return Hypothesis{Code: "stack_redundancy", Cause: "堆叠冗余或保护状态异常", Counterevidence: "当前成员仍可能转发", Verify: "核对成员、堆叠链路和多主检测状态"}
	case prefix == "health":
		return Hypothesis{Code: rule, Cause: "设备资源或硬件状态异常", Counterevidence: "单次异常未必持续影响业务", Verify: "核实设备读数、异常持续时间和报障窗口"}
	case prefix == "routing" || prefix == "stp":
		return Hypothesis{Code: prefix + "_change", Cause: "转发路径变化", Counterevidence: "备用路径可能已接管业务", Verify: "核对对应 VLAN、路由域及实际转发路径"}
	default:
		return Hypothesis{Code: "device_risk", Cause: "设备侧风险可能影响业务", Counterevidence: "尚未确认与报障时间和业务路径的关联", Verify: "按检查项核对设备状态及故障时间窗，复测受影响业务"}
	}
}

// PrimarySubject is the first ranked issue or anomalous observation in a
// report. A known scope remains useful even when all checks lack evidence.
func (r Report) PrimarySubject() (Subject, bool) {
	if len(r.Issues) > 0 {
		i := r.Issues[0]
		mgmt := management(i)
		return Subject{Mgmt: mgmt, Port: i.Rank.Port}, mgmt != ""
	}
	if len(r.Checks) == 0 {
		return Subject{}, false
	}
	for _, check := range r.Checks {
		if check.State == Abnormal {
			return check.Subject, true
		}
	}
	return r.Checks[0].Subject, true
}
