// Package operator exposes SWTele tasks and human-operated routes to linked clients.
package operator

import (
	"cmp"
	"context"
	"io"
	"maps"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/term"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/swtele/internal/bootstrap"
	domain "github.com/gatework/swtele/internal/cli"
	"github.com/gatework/swtele/internal/workflow"
)

// MaxQueryRefresh bounds the number of devices in a scoped supplemental read.
const MaxQueryRefresh = workflow.MaxQueryRefresh

// HumanOnly reports direct operations unavailable to AI clients even
// when a client may request a scoped supplemental collection.
func HumanOnly(item op.Operation) bool {
	return strings.HasPrefix(item.ID, "swtele.") && (item.Effect == "watch" || item.Effect == "collect" && item.ID != "swtele.refresh")
}

// Operations returns executable tasks for the suite's request-selected environment.
func Operations() []op.Operation { return operations(scope{}) }

// OperationsForEnvironment binds all operations and artifact references to the serving environment.
func OperationsForEnvironment(environment, artifactRoot string) []op.Operation {
	return operations(scope{environment: environment, artifacts: artifactRoot, bound: true})
}

type scope struct {
	environment, artifacts string
	bound                  bool
}

type invocationKey struct{}

func operations(s scope) []op.Operation {
	root := domain.OperatorCommands()
	// Local-only commands must also stay out of the automatic operator_cli
	// fallback. In particular no linked client can mutate maintenance windows.
	for _, name := range []string{"evidence", "doctor", "silence", "maintenance"} {
		if local, _, err := root.Find([]string{name}); err == nil && local != root {
			root.RemoveCommand(local)
		}
	}
	for _, name := range []string{"patrol", "review"} {
		if cmd, _, err := root.Find([]string{name}); err == nil && cmd != root {
			root.RemoveCommand(cmd)
		}
	}
	items := op.Catalog(root, func(ctx context.Context, args []string, out, errOut io.Writer) int {
		call, ok := ctx.Value(invocationKey{}).(*invocation)
		if !ok {
			return domain.ExitError
		}
		return call.run(ctx, args, out, errOut)
	}, routes(root, s.bound))
	for i := range items {
		// Keep the native route for CommandLine while publishing a task name.
		if items[i].ID == "swtele.duty" {
			items[i].ID = "swtele.triage"
		}
		declareResult(&items[i])
		configure(s, &items[i])
		switch items[i].ID {
		case "swtele.situation", "swtele.telemetry.catalog", "swtele.telemetry.coverage", "swtele.telemetry.summary":
			bindTelemetry(&items[i])
		case "swtele.triage", "swtele.diagnose":
			bindInspection(&items[i])
		case "swtele.intent", "swtele.drift", "swtele.measurement", "swtele.dependencies", "swtele.impact", "swtele.redundancy":
			bindAtomic(&items[i])
		}
		bindDeviceRead(&items[i])
		versions := domain.ResultVersions(items[i].ID)
		switch items[i].ID {
		case "swtele.device", "swtele.device.live", "swtele.device.collect":
			versions = []int{2}
		}
		items[i] = items[i].WithResultVersions(versions...)
	}
	extra := append(replay.Operations(items, "swtele", s.environment, s.bound), modelOperation(s))
	for _, item := range extra {
		items = append(items, item.WithResultVersions(1))
	}
	bound := ""
	if s.bound {
		bound = cmp.Or(s.environment, "default")
	}
	items = patrol.BindWithReview(items, "swtele", ReadPatrol, bound)
	if s.bound {
		return managedAccess(items)
	}
	for i := range items {
		if items[i].ID == "swtele.device.detail" {
			items[i] = managedAccess(items[i : i+1])[0]
		}
	}
	return items
}

type fields = map[string]any

func configure(s scope, item *op.Operation) {
	id := strings.TrimPrefix(item.ID, "swtele.")
	properties, _ := item.InputSchema["properties"].(fields)
	if s.bound {
		delete(properties, "environment")
	}
	if item.Effect == "operator_cli" {
		declareHandoff(s, id, item, properties)
		return
	}
	declareInputs(s, id, item, properties)
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, in fields) (fields, error) {
		for key := range in {
			if _, exists := properties[key]; !exists {
				return invalid(id, in), nil
			}
		}
		args := maps.Clone(in)
		call := invocation{scope: s}
		defer func() { call.files.Close() }()
		if err := call.prepare(ctx, id, args); err != nil {
			return invalid(id, in), ctx.Err()
		}
		doc, err := invoke(context.WithValue(ctx, invocationKey{}, &call), args)
		if err != nil {
			return nil, err
		}
		return call.finish(ctx, doc)
	}
}

func declareInputs(s scope, id string, item *op.Operation, properties fields) {
	base := strings.TrimSuffix(strings.TrimSuffix(id, ".live"), ".collect")
	switch base {
	case "locate":
		properties["target"] = operand()
		properties["targets"] = fields{"type": "array", "minItems": 1, "maxItems": 256, "items": operand()}
		item.InputSchema["oneOf"] = []any{fields{"required": []string{"target"}}, fields{"required": []string{"targets"}}}
	case "device":
		properties["target"] = operand()
	case "ledger.diff":
		for _, key := range []string{"from", "to"} {
			properties[key] = fields{"type": "string", "pattern": batchID.String()}
		}
	case "cache.import", "cache.import.preview", "settings.import.preview", "settings.validate":
		properties["file"] = fileField()
		if id != "settings.validate" {
			item.InputSchema["required"] = []string{"file"}
		}
	case "ledger.build":
		properties["forwarding"] = fileField()
	case "collect", "collect.preview":
		properties["configs"] = fileField()
		var names []string
		for _, c := range bootstrap.Capabilities() {
			names = append(names, string(c.ID))
		}
		properties["dimension"] = fields{"type": "array", "minItems": 1, "maxItems": 64,
			"items": fields{"type": "string", "enum": names}}
	case "report.export", "topology.export", "discover.export":
		options := exportFormats[id]
		properties["format"] = fields{"type": "string", "enum": options, "default": options[0]}
		item.Description += "，以选定格式导出工件并返回相对路径。"
	case "watch":
		if s.bound {
			properties["rounds"] = fields{"type": "integer", "minimum": 1, "default": 1}
			item.Description = "在当前请求内完成指定轮数的采集和评估，首轮立即执行，默认一轮。"
		}
	}
	for name := range numericFlags {
		if field, ok := properties[name].(fields); ok {
			field["type"] = "number"
		}
	}
	if strings.HasSuffix(id, ".preview") {
		item.Description = "仅预览：" + item.Description
	}
	if strings.HasSuffix(id, ".live") {
		item.Description = "本次联机读取：" + item.Description
	}
	if strings.HasSuffix(id, ".collect") {
		item.Description = "采集并建立台账后查询：" + item.Description
	}
}

func operand() fields {
	return fields{"type": "string", "minLength": 1, "maxLength": 4096, "pattern": "^[^-\\r\\n\\x00][^\\r\\n\\x00]*$"}
}

func fileField() fields {
	return fields{"type": "string", "minLength": 1, "description": "当前环境 artifacts 目录内的相对路径", "pattern": filePattern}
}

func invalid(id string, args fields) fields {
	operation := "swtele." + id
	var detail *bool
	if value, ok := args["detail"].(bool); ok {
		detail = &value
	}
	version := domain.ResultVersion(operation, detail, args["rule"] != nil)
	return term.OperationDocument(operation, "", fields{"schema": operation + ".v" + strconv.Itoa(version), "status": "invalid", "result": nil, "evidence": []any{}, "issues": []any{fields{"code": "invalid_arguments"}}, "next_actions": []any{}})
}

// ReadPatrol provides the same offline view for the suite and the module.
func ReadPatrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	return domain.Patrol(ctx, q)
}
