package workflow

import (
	"maps"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

// TelemetryCatalog describes supported observations, independently of fleet
// coverage. A dimension without a replay table is still a valid coverage key.
type TelemetryCatalog struct {
	Dimensions []TelemetryDimension `json:"dimensions"`
	Metrics    []TelemetryMetric    `json:"metrics"`
}

// TelemetryDimension links a model dimension to supported replay tables and metrics.
type TelemetryDimension struct {
	Dimension evidence.Dimension `json:"dimension"`
	Title     string             `json:"title"`
	Tables    []string           `json:"tables"`
	Metrics   []metrics.Metric   `json:"metrics"`
}

// TelemetryMetric describes the scope, unit and comparison rules of a reading.
type TelemetryMetric struct {
	Metric         metrics.Metric       `json:"metric"`
	Title          string               `json:"title"`
	Dimension      evidence.Dimension   `json:"dimension"`
	Scope          string               `json:"scope"`
	Kind           string               `json:"kind"`
	Unit           string               `json:"unit"`
	CompareBy      string               `json:"compare_by"`
	WindowRequired bool                 `json:"window_required"`
	Requires       []evidence.Dimension `json:"requires"`
	Trend          bool                 `json:"trend"`
}

var telemetryTitles = map[evidence.Dimension]string{
	swtele.DimSystem: "系统信息", swtele.DimVersion: "运行版本", swtele.DimClock: "设备时钟", swtele.DimNTP: "时间同步",
	swtele.DimAccessSessions: "接入会话", swtele.DimVRFs: "虚拟路由实例", swtele.DimRouteSummary: "路由统计", swtele.DimRoutePrefixes: "路由前缀",
	swtele.DimCPU: "CPU", swtele.DimMemory: "内存", swtele.DimAlarms: "设备告警", swtele.DimEnvironment: "环境与温度",
	swtele.DimInterfaces: "接口状态", swtele.DimCounters: "接口计数器", swtele.DimRates: "接口速率", swtele.DimAddresses: "接口地址",
	swtele.DimOptics: "光模块诊断", swtele.DimOpticsInv: "光模块清单", swtele.DimAggregates: "链路聚合", swtele.DimStack: "堆叠",
	swtele.DimMAD: "多活检测", swtele.DimSTP: "生成树", swtele.DimNeighbors: "直连邻居", swtele.DimARP: "ARP 表",
	swtele.DimMAC: "MAC 表", swtele.DimForwarding: "转发表", swtele.DimRouteLookups: "路由查找", swtele.DimOSPF: "OSPF 邻居",
	swtele.DimBGP: "BGP 邻居", swtele.DimFlap: "接口抖动", swtele.DimLogs: "设备日志", swtele.DimConfig: "配置意图",
	swtele.DimConfigBackup: "配置备份",
}

// TelemetryDimensions lists all model dimensions in stable order.
func TelemetryDimensions() []evidence.Dimension {
	return slices.Sorted(maps.Keys(telemetryTitles))
}

// CatalogTelemetry builds a detached catalog from the model and measurement registries.
func CatalogTelemetry() TelemetryCatalog {
	var c TelemetryCatalog
	for _, name := range MeasurementMetrics() {
		c.Metrics = append(c.Metrics, describeMetric(metrics.Metric(name)))
	}
	for _, dim := range TelemetryDimensions() {
		d := TelemetryDimension{Dimension: dim, Title: telemetryTitles[dim], Tables: []string{}, Metrics: []metrics.Metric{}}
		for _, t := range modelTables {
			if slices.Contains(t.dims, dim) {
				d.Tables = append(d.Tables, t.name)
			}
		}
		for _, m := range c.Metrics {
			if m.Dimension == dim {
				d.Metrics = append(d.Metrics, m.Metric)
			}
		}
		c.Dimensions = append(c.Dimensions, d)
	}
	return c
}

func describeMetric(m metrics.Metric) TelemetryMetric {
	x := TelemetryMetric{Metric: m, Title: m.Title(), Dimension: m.Dimension(), Scope: "device", Kind: "gauge", Unit: m.Unit(), CompareBy: "change", WindowRequired: m.Windowed(), Requires: []evidence.Dimension{m.Dimension()}, Trend: true}
	if m.PortLevel() {
		x.Scope = "port"
	}
	if m.Counter() {
		x.Kind, x.CompareBy = "counter", "delta"
	}
	if measurementSpecs[string(m)].needsLink {
		x.Requires = append(x.Requires, swtele.DimInterfaces)
	}
	return x
}
