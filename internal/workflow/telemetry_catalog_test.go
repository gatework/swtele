package workflow

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

func TestTelemetryCatalogMappings(t *testing.T) {
	t.Parallel()
	c := CatalogTelemetry()
	if len(c.Dimensions) != 33 || len(c.Metrics) != 14 || len(MeasurementMetrics()) != len(metrics.Metrics()) {
		t.Fatalf("catalog sizes %d %d", len(c.Dimensions), len(c.Metrics))
	}
	seen := map[evidence.Dimension]bool{}
	linked := map[metrics.Metric]evidence.Dimension{}
	for _, d := range c.Dimensions {
		if seen[d.Dimension] || d.Title == "" {
			t.Fatal(d)
		}
		seen[d.Dimension] = true
		for _, name := range d.Tables {
			if !slices.Contains(ModelDimensions(name), d.Dimension) {
				t.Fatal(d)
			}
		}
		for _, name := range d.Metrics {
			linked[name] = d.Dimension
		}
	}
	for _, name := range ModelTables() {
		for _, dim := range ModelDimensions(name) {
			if !seen[dim] {
				t.Fatal(name, dim)
			}
		}
	}
	for _, m := range c.Metrics {
		if !m.Trend || m.Title == "" || m.Unit == "" || m.Dimension != linked[m.Metric] || m.Dimension != MeasurementDimension(string(m.Metric)) || (m.Kind == "counter") != m.Metric.Counter() || (m.Scope == "port") != MeasurementNeedsPort(string(m.Metric)) || m.WindowRequired != (m.Dimension == swtele.DimRates) || slices.Contains(m.Requires, swtele.DimInterfaces) != (m.Metric == metrics.Rx || m.Metric == metrics.Util) {
			t.Fatal(m)
		}
		if got, err := metrics.ParseMetric(string(m.Metric)); err != nil || got != m.Metric {
			t.Fatal(got, err)
		}
	}
	c.Dimensions[0].Title = ""
	c.Metrics[0].Requires[0] = ""
	fresh := CatalogTelemetry()
	if fresh.Dimensions[0].Title == "" || fresh.Metrics[0].Requires[0] == "" {
		t.Fatal("shared catalog")
	}
}
