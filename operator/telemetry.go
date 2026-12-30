package operator

import (
	"context"
	"encoding/json"
	"strings"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele/internal/workflow"
)

// Fleet aggregates cannot be authorized by filtering rows after aggregation.
func bindTelemetry(item *op.Operation) {
	id := item.ID
	telemetrySchema(item)
	validate := op.InputValidator(item.InputSchema)
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, input fields) (fields, error) {
		if op.DeviceAuthorization(ctx) != nil {
			return nil, op.ErrDenied
		}
		if err := validate(input); err != nil {
			return invalid(strings.TrimPrefix(id, "swtele."), input), ctx.Err()
		}
		doc, err := invoke(ctx, input)
		if err != nil {
			return nil, err
		}
		doc["next_actions"] = []any{}
		if err := inspectionEvidence(doc); err != nil {
			return nil, err
		}
		raw, ok := doc["result"].(json.RawMessage)
		if !ok || len(raw) == 0 || string(raw) == "null" {
			return doc, nil
		}
		var page struct {
			Next  []fields `json:"next_actions"`
			Items []struct {
				Next []fields `json:"next_actions"`
			} `json:"items"`
		}
		if json.Unmarshal(raw, &page) != nil {
			return nil, op.ErrResult
		}
		for _, row := range page.Items {
			if len(row.Next) > 0 {
				page.Next = append(row.Next, page.Next...)
				break
			}
		}
		if len(page.Next) > 0 {
			doc["next_actions"] = page.Next
		}
		return doc, nil
	}
}

func telemetrySchema(item *op.Operation) {
	id := item.ID
	props, _ := item.InputSchema["properties"].(fields)
	if id != "swtele.telemetry.catalog" {
		props["limit"] = fields{"type": "integer", "minimum": 1, "maximum": 100, "default": inspectionLimit}
		props["offset"] = fields{"type": "integer", "minimum": 0}
		props["cursor"] = fields{"type": "string", "pattern": "^[0-9a-f]{64}$"}
		props["site-key"] = fields{"type": "string", "pattern": "^(unknown|[0-9a-f]{64})$"}
		for _, key := range []string{"batch", "compare"} {
			if props[key] != nil {
				props[key] = fields{"type": "string", "pattern": batchID.String()}
			}
		}
		item.InputSchema["if"] = fields{"required": []string{"offset"}, "properties": fields{"offset": fields{"minimum": 1}}}
		item.InputSchema["then"] = fields{"required": []string{"cursor"}}
	}
	switch id {
	case "swtele.situation":
		item.Description = "值班全网态势。自动比较同范围常规巡检，找出恶化站点、核心链路故障、潜在影响和盲区。后续补采与连续劣化观察单列。只读，不触发通知。显式复核同时指定 batch 与 compare。"
		props["section"] = fields{"type": "string", "enum": []string{"all", "sites", "findings", "observations"}, "default": "all"}
		item.InputSchema["allOf"] = []any{fields{"if": fields{"required": []string{"batch"}}, "then": fields{"required": []string{"compare"}}}, fields{"if": fields{"required": []string{"compare"}}, "then": fields{"required": []string{"batch"}}}}
	case "swtele.telemetry.catalog":
		item.Description = "发现可查询的遥测维度、模型表、指标、单位、范围和比较前提。只读静态目录，实际覆盖请查 telemetry.coverage。"
	case "swtele.telemetry.coverage":
		item.Description = "核实遥测覆盖盲区。按站点、角色、维度统计采集失败、未请求、复用、继承和过期，保留未成功的目标。只读。"
		props["dimension"] = fields{"type": "string", "enum": workflow.TelemetryDimensions()}
		props["device-key"] = fields{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	case "swtele.telemetry.summary":
		item.Description = "查询全网遥测指标分布和排名，比较两批 CRC、丢弃、收光、负载或 CPU 变化。仅汇总可比样本，沿用设备键下钻。只读。"
		props["metric"] = fields{"type": "string", "enum": workflow.MeasurementMetrics()}
		props["port"] = operand()
	}
}
