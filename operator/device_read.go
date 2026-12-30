package operator

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/query"
)

// deviceRead is the public MCP projection. Keep the local CLI's complete
// structured result on the separately authorized device.detail operation.
type deviceRead struct {
	DeviceKey  string                     `json:"device_key"`
	Observed   time.Time                  `json:"observed"`
	Interfaces []deviceInterface          `json:"interfaces"`
	Coverage   map[string]evidence.Status `json:"coverage"`
}

type deviceInterface struct {
	Name  string       `json:"name"`
	Admin swtele.State `json:"admin,omitempty"`
	Oper  swtele.State `json:"oper,omitempty"`
	Speed *uint64      `json:"speed_bps,omitempty"`
}

func projectDevices(raw json.RawMessage) ([]deviceRead, error) {
	var input []struct {
		Identity   device.Device     `json:"identity"`
		Observed   time.Time         `json:"observed"`
		Coverage   evidence.Coverage `json:"coverage"`
		Interfaces []deviceInterface `json:"interfaces"`
	}
	if json.Unmarshal(raw, &input) != nil {
		return nil, op.ErrResult
	}
	out := make([]deviceRead, 0, len(input))
	for _, d := range input {
		row := deviceRead{DeviceKey: swtele.ObservationKey(d.Identity), Observed: d.Observed, Interfaces: []deviceInterface{}, Coverage: make(map[string]evidence.Status)}
		for _, dim := range []evidence.Dimension{swtele.DimConfigBackup, swtele.DimConfig, swtele.DimInterfaces, swtele.DimAggregates} {
			row.Coverage[string(dim)] = d.Coverage.Status(dim)
		}
		for _, p := range d.Interfaces {
			if swtele.ValidPortName(p.Name) {
				p.Admin, p.Oper = publicState(p.Admin), publicState(p.Oper)
				row.Interfaces = append(row.Interfaces, p)
			}
		}
		out = append(out, row)
	}
	return out, nil
}

func publicState(s swtele.State) swtele.State {
	switch s {
	case swtele.StateUnknown, swtele.StateUp, swtele.StateDown, swtele.StateStandby, swtele.StateTesting, swtele.StateMonitoring:
		return s
	default:
		return swtele.StateUnknown
	}
}

// Bounded operation projections apply to both direct and managed catalogues.
// A read grant alone never authorizes the complete structured device.
func bindDeviceRead(item *op.Operation) {
	id := item.ID
	base := strings.TrimSuffix(strings.TrimSuffix(id, ".live"), ".collect")
	if id == "swtele.device.detail" {
		item.Effect = "read"
		*item = item.WithSensitiveRead()
		item.Description = "读取完整设备结构化详情，包含配置描述和地址。需要敏感读取权限。"
		return
	}
	if base != "swtele.device" && base != "swtele.port" && base != "swtele.errors" && id != "swtele.ledger.diff" && id != "swtele.ledger.changes" {
		return
	}
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, input fields) (fields, error) {
		doc, err := invoke(ctx, input)
		if err != nil || doc == nil {
			return doc, err
		}
		if base == "swtele.device" {
			doc["result_version"] = 2
		}
		raw, ok := doc["result"].(json.RawMessage)
		if !ok && doc["result"] != nil {
			return nil, op.ErrResult
		}
		delete(doc, "freshness")
		doc["next_actions"] = []any{}
		if !ok || string(raw) == "null" {
			// Argument errors have no observation. The binding can return
			// these before the CLI has encoded its evidence envelope.
			doc["evidence"] = []any{}
			return doc, nil
		}
		if err := inspectionEvidence(doc); err != nil {
			return nil, err
		}
		switch base {
		case "swtele.device":
			doc["result"], err = projectDevices(raw)
		case "swtele.port", "swtele.errors":
			doc["result"], err = projectPorts(raw)
		default:
			doc["result"], err = projectChanges(raw, id)
		}
		if err != nil {
			return nil, err
		}
		return doc, nil
	}
}

type wireRow map[string]json.RawMessage

// Decode only public columns. A typed model also bounds nested fields in
// switchport and observation data read from older publications.
type portRead struct {
	DeviceKey    string                    `json:"device_key"`
	Port         string                    `json:"port"`
	Admin        swtele.State              `json:"admin,omitempty"`
	Oper         swtele.State              `json:"oper,omitempty"`
	Speed        *uint64                   `json:"speed_bps"`
	Aggregate    string                    `json:"aggregate,omitempty"`
	Switching    *swtele.Switchport        `json:"switching,omitempty"`
	Role         string                    `json:"role"`
	MACs         int                       `json:"macs"`
	CRC          *uint64                   `json:"crc"`
	Errors       *uint64                   `json:"input_errors"`
	Packets      *uint64                   `json:"input_packets"`
	Growth       *uint64                   `json:"error_growth"`
	Counters     []query.CounterReading    `json:"counters,omitempty"`
	Observations []workflow.ObservationRef `json:"observations,omitempty"`
}

func projectPorts(raw json.RawMessage) ([]portRead, error) {
	var rows []portRead
	if json.Unmarshal(raw, &rows) != nil {
		return nil, op.ErrResult
	}
	for i := range rows {
		p := &rows[i]
		if !swtele.ValidPortName(p.Port) {
			p.Port = ""
		}
		p.Admin, p.Oper = publicState(p.Admin), publicState(p.Oper)
		if !swtele.ValidAggregateName(p.Aggregate) {
			p.Aggregate = ""
		}
		switch p.Role {
		case "edge", "infra", "stack", "unused", "unknown":
		default:
			p.Role = "unknown"
		}
		if sw := p.Switching; sw != nil {
			switch sw.Mode {
			case swtele.ModeAccess, swtele.ModeTrunk, swtele.ModeHybrid, swtele.ModeRouted, swtele.ModeUnknown:
			default:
				sw.Mode = swtele.ModeUnknown
			}
		}
		for j := range p.Observations {
			ref := &p.Observations[j]
			ref.Mgmt = ""
			if !swtele.ValidPortName(ref.Port) {
				ref.Port = ""
			}
		}
	}
	return rows, nil
}

// Free-text port descriptions and VLAN names are not safe before/after
// values. Preserve the category so a change never silently disappears.
func projectChanges(raw json.RawMessage, id string) (any, error) {
	var diff wireRow
	if id == "swtele.ledger.diff" {
		if json.Unmarshal(raw, &diff) != nil {
			return nil, op.ErrResult
		}
		if gaps, ok := diff["not_comparable"]; ok {
			var rows []delta.Gap
			if json.Unmarshal(gaps, &rows) != nil {
				return nil, op.ErrResult
			}
			for i := range rows {
				maskConfigGap(&rows[i])
			}
			b, err := json.Marshal(rows)
			if err != nil {
				return nil, op.ErrResult
			}
			diff["not_comparable"] = b
		}
		raw = diff["changes"]
	}
	var rows []wireRow
	if json.Unmarshal(raw, &rows) != nil {
		return nil, op.ErrResult
	}
	for _, row := range rows {
		if gap, ok := row["not_comparable"]; ok {
			var g delta.Gap
			if json.Unmarshal(gap, &g) != nil {
				return nil, op.ErrResult
			}
			maskConfigGap(&g)
			b, err := json.Marshal(g)
			if err != nil {
				return nil, op.ErrResult
			}
			row["not_comparable"] = b
		}
		maskConfigChange(row)
	}
	if diff == nil {
		return rows, nil
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return nil, op.ErrResult
	}
	diff["changes"] = b
	return diff, nil
}

func maskConfigChange(row wireRow) {
	switch string(row["kind"]) {
	case `"port_description"`, `"vlan"`:
		var key string
		if json.Unmarshal(row["key"], &key) != nil || !swtele.ValidPortName(key) {
			delete(row, "key")
		}
		delete(row, "before")
		delete(row, "after")
		row["redacted"] = json.RawMessage("true")
	case `"config_port"`:
	default:
		return
	}
	delete(row, "device")
	delete(row, "device_id")
	delete(row, "mgmt")
}

func maskConfigGap(g *delta.Gap) {
	if g.Kind == delta.ConfigPort || g.Kind == delta.VLAN || g.Kind == delta.PortDesc || g.Dimension == swtele.DimConfig {
		g.Mgmt = ""
	}
}
