package operator

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"time"

	op "github.com/gatework/netops/v2/operator"

	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
)

const inspectionLimit = 20

// bindInspection narrows the native read-only route for conversational use.
// Validate here too: callers can invoke an operation without a Registry.
func bindInspection(item *op.Operation) {
	id := item.ID
	props, _ := item.InputSchema["properties"].(fields)
	props["limit"] = fields{"type": "integer", "minimum": 1, "maximum": 100, "default": inspectionLimit}
	props["offset"] = fields{"type": "integer", "minimum": 0}
	pinned := []string{"batch"}
	if id == "swtele.triage" {
		item.Description = "值班交接时判断今天先处理什么。按告警优先级列出核心交换机故障、影响范围和待复核问题。用 changes 查新增风险和已恢复告警，用 decisions 回查巡检决策。只读，翻页沿用 batch 和 cursor。"
		pinned = append(pinned, "cursor")
		props["cursor"] = fields{"type": "string", "minLength": 1, "maxLength": 4096}
	} else {
		item.Description = "网络报障排查。用户反馈网络很卡、网速慢、终端丢包、间歇掉线或时断时续时，按 IP、MAC、设备端口或两端路径诊断。用 compare 对比旧批次，核实昨天的问题是否恢复。只读，翻页沿用 batch，未发现异常不代表业务可达。"
		props["target"] = operand()
		props["compare"] = fields{"type": "string", "pattern": batchID.String()}
		props["symptom"] = fields{"type": "string", "enum": diagnosis.Symptoms(), "default": "auto"}
		props["vlan"] = fields{"type": "integer", "minimum": 1, "maximum": 4094}
	}
	item.InputSchema["if"] = fields{"required": []string{"offset"}, "properties": fields{"offset": fields{"minimum": 1}}}
	item.InputSchema["then"] = fields{"required": pinned}
	bindReadResult(item, true)
}

func bindAtomic(item *op.Operation) {
	switch item.ID {
	case "swtele.intent":
		item.Description = "查询交换机端口配置意图。接口配置了什么，允许哪些 VLAN，PVID、管理状态和聚合归属是什么，两批端口配置变更了什么。compare 指定早期批次。只读。"
	case "swtele.drift":
		item.Description = "检查端口配置漂移。端口配置与运行态是否一致，哪些字段存在偏差，证据是否充分。只读。"
	case "swtele.measurement":
		item.Description = "核实单项实测值。比较两批 CRC 增长了多少，单个接口的错包比上次多了多少，入口流量是多少，收光、CPU、内存或温度如何变化。端口指标需 port，compare 指定早期批次。只读。"
	case "swtele.dependencies":
		item.Description = "查看交换机的上游和下游设备依赖，核实接入交换机连到哪台核心。按角色推断方向，只列双向确认的直连链路，最多查三跳。只读。"
	case "swtele.redundancy":
		item.Description = "检查交换机链路聚合和堆叠冗余。聚合口还剩几条链路，堆叠成员是否有冗余，剩余链路容量是多少。按活动成员线速合计，不保证可用带宽。只读。"
	case "swtele.impact":
		item.Description = "评估故障影响范围。maintenance 离线推演检修单端口、聚合组或整台设备对 VLAN 网关路径、冗余和容量的影响。指定聚合组的 port 并传 each-member=true 逐根模拟，默认移除整组。上联断了会影响哪些设备，列出可能波及的下游设备及端口，统计本地学习的 MAC。无法据此确定中断的用户数。只读。"
	}
	p, _ := item.InputSchema["properties"].(fields)
	if item.ID == "swtele.impact" {
		p["vlan"] = fields{"type": "integer", "minimum": 1, "maximum": 4094}
		p["compare"] = fields{"type": "string", "pattern": batchID.String()}
		item.InputSchema["allOf"] = []any{fields{
			"if":   fields{"required": []string{"maintenance"}, "properties": fields{"maintenance": fields{"const": true}}},
			"then": fields{"not": fields{"required": []string{"depth"}}},
			"else": fields{"not": fields{"anyOf": []any{fields{"required": []string{"vlan"}}, fields{"required": []string{"compare"}}, fields{"required": []string{"detail"}}, fields{"required": []string{"each-member"}}}}},
		}, fields{
			"if":   fields{"required": []string{"each-member"}, "properties": fields{"each-member": fields{"const": true}}},
			"then": fields{"required": []string{"port", "maintenance"}},
		}}
	}
	p["target"] = operand()
	p["port"] = operand()
	item.Description += " 从态势下钻时仅用 batch 和 device-key 定位设备，隐藏地址和名称。"
	p["device-key"] = fields{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "配合 batch 脱敏查询，或核对 target 的 device_key，防止设备替换"}
	item.InputSchema["anyOf"] = []any{fields{"required": []string{"target"}}, fields{"required": []string{"batch", "device-key"}}}
	if item.ID == "swtele.intent" || item.ID == "swtele.drift" {
		if item.ID == "swtele.intent" {
			p["compare"] = fields{"type": "string", "pattern": batchID.String(), "description": "早期配置台账批次"}
		}
		bindReadResult(item, false)
		return
	}
	if item.ID == "swtele.measurement" {
		p["compare"] = fields{"type": "string", "pattern": batchID.String(), "description": "早期台账批次，用于比较两次实测值"}
		names := workflow.MeasurementMetrics()
		p["metric"] = fields{"type": "string", "enum": names}
		var portMetrics []string
		for _, name := range names {
			if workflow.MeasurementNeedsPort(name) {
				portMetrics = append(portMetrics, name)
			}
		}
		item.InputSchema["if"] = fields{"properties": fields{"metric": fields{"enum": portMetrics}}}
		item.InputSchema["then"] = fields{"required": []string{"port"}}
		item.InputSchema["else"] = fields{"not": fields{"required": []string{"port"}}}
	} else {
		p["limit"] = fields{"type": "integer", "minimum": 1, "maximum": 100, "default": inspectionLimit}
		p["offset"] = fields{"type": "integer", "minimum": 0}
		if p["depth"] != nil {
			p["depth"] = fields{"type": "integer", "minimum": 1, "maximum": 3, "default": 1}
		}
		if p["direction"] != nil {
			p["direction"] = fields{"type": "string", "enum": []string{"both", "upstream", "downstream"}, "default": "both"}
		}
		item.InputSchema["if"] = fields{"required": []string{"offset"}, "properties": fields{"offset": fields{"minimum": 1}}}
		item.InputSchema["then"] = fields{"required": []string{"batch"}}
	}
	bindReadResult(item, false)
}

// Registry calls and direct calls must enforce the same read contract.
func bindReadResult(item *op.Operation, task bool) {
	id := item.ID
	validate := op.InputValidator(item.InputSchema)
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, input fields) (fields, error) {
		// Atomic reads require environment access. A pinned key identifies
		// the root, but even a single-root report can traverse other devices.
		if !task && op.DeviceAuthorization(ctx) != nil {
			return nil, op.ErrDenied
		}
		if err := validate(input); err != nil {
			return invalid(strings.TrimPrefix(id, "swtele."), input), ctx.Err()
		}
		if task && input["limit"] == nil {
			args := fields{"limit": inspectionLimit}
			maps.Copy(args, input)
			input = args
		}
		doc, err := invoke(ctx, input)
		if err != nil {
			return nil, err
		}
		// The native runner derives its operation ID from the CLI path.
		doc["operation"] = id
		// Native errors can suggest local setup commands. Only return actions
		// generated by the bounded workflow, never the shell fallback.
		doc["next_actions"] = []any{}
		if err := inspectionEvidence(doc); err != nil {
			return nil, err
		}
		switch id {
		case "swtele.impact":
			err = maintenanceAction(doc, input)
		case "swtele.diagnose":
			err = projectDiagnosis(doc)
		case "swtele.triage":
			err = dutyAction(doc)
		}
		if err != nil {
			return nil, err
		}
		return doc, nil
	}
}

// Keep all per-item actions available without repeating the entire page of
// suggestions in the envelope. Do not prompt for already resolved issues.
func dutyAction(doc fields) error {
	raw, ok := doc["result"].(json.RawMessage)
	var page struct {
		Items []struct {
			State       string   `json:"state"`
			Disposition string   `json:"disposition"`
			NextActions []fields `json:"next_actions"`
			Action      fields   `json:"action"`
		} `json:"items"`
	}
	if !ok || json.Unmarshal(raw, &page) != nil {
		return op.ErrResult
	}
	for _, item := range page.Items {
		if item.State != alert.Resolved && item.Disposition != alert.Silenced && item.Action != nil {
			doc["next_actions"] = append([]fields{item.Action}, item.NextActions...)
			break
		}
	}
	return nil
}

// Keep local commands, private receipts and unconstrained finding metadata out
// of the linked result. The public projection also defines its output schema.
type diagnosticReport struct {
	Request    diagnosis.Request          `json:"request"`
	Target     string                     `json:"target"`
	Batch      string                     `json:"batch"`
	At         time.Time                  `json:"at"`
	Summary    string                     `json:"summary"`
	Checks     []diagnosis.CheckResult    `json:"checks"`
	Issues     []diagnosticIssue          `json:"issues"`
	Hypotheses []diagnosis.Hypothesis     `json:"hypotheses,omitempty"`
	Locations  []workflow.DiagnosticEnd   `json:"locations,omitempty"`
	Path       *workflow.DiagnosticPath   `json:"path,omitempty"`
	Gaps       []string                   `json:"gaps,omitempty"`
	Review     *workflow.DiagnosticReview `json:"review,omitempty"`
	Impact     *workflow.Impact           `json:"impact,omitempty"`
}

type diagnosticIssue struct {
	Key        string    `json:"key,omitempty"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
	Finding    struct {
		Rule     string `json:"rule"`
		Severity string `json:"severity"`
		Subject  string `json:"subject"`
		Title    string `json:"title"`
		Detail   string `json:"detail,omitempty"`
	} `json:"finding"`
	Rank     priority.Result `json:"rank"`
	Silenced bool            `json:"silenced"`
}

func projectDiagnosis(doc fields) error {
	raw, ok := doc["result"].(json.RawMessage)
	if !ok {
		return op.ErrResult
	}
	var r *struct {
		diagnosticReport
		Actions []any `json:"actions"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return op.ErrResult
	}
	if r == nil {
		return nil
	}
	doc["result"] = r.diagnosticReport
	if len(r.Actions) > 0 {
		doc["next_actions"] = r.Actions
	}
	return nil
}

// Successful queries and expired-batch diagnostics can carry private receipts.
// An empty array is the standard representation for unavailable evidence.
func inspectionEvidence(doc fields) error {
	raw, ok := doc["evidence"].(json.RawMessage)
	if !ok {
		return op.ErrResult
	}
	if string(raw) == "[]" {
		return nil
	}
	var evidence map[string]json.RawMessage
	if json.Unmarshal(raw, &evidence) != nil {
		return op.ErrResult
	}
	for key := range evidence {
		switch key {
		case "mode", "assessment", "environment", "batch", "collection_id", "comparison_batch", "comparison_collection_id", "comparison_status", "expired_batches", "page":
		default:
			delete(evidence, key)
		}
	}
	doc["evidence"] = evidence
	return nil
}
