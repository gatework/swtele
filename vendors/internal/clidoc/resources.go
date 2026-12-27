package clidoc

import (
	"math"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
)

// A heading, an empty processor slot, or an earlier command's reading
// cannot establish that this response measured the requested resource.
func (d *Doc) checkResources(dims []evidence.Dimension, cpu []swtele.CPULoad, memory []swtele.MemoryUsage) {
	if slices.Contains(dims, swtele.DimCPU) && (len(cpu) == 0 || slices.ContainsFunc(cpu, func(c swtele.CPULoad) bool {
		_, ok := c.Utilization()
		return !ok
	})) {
		d.Degrade(swtele.DimCPU, "missing_cpu", nil)
	}
	if slices.Contains(dims, swtele.DimMemory) && (len(memory) == 0 || slices.ContainsFunc(memory, func(m swtele.MemoryUsage) bool {
		_, ok := m.UsedPercent()
		return !ok
	})) {
		d.Degrade(swtele.DimMemory, "missing_memory", nil)
	}
}

// Percentage reads a 0..100 utilization or idle percentage.
func (d *Doc) Percentage(dim evidence.Dimension, line *parse.Line, text string) swtele.Opt[float64] {
	if v := decimal(strings.TrimSuffix(text, "%")); v.OK && v.V >= 0 && v.V <= 100 {
		return v
	}
	d.Degrade(dim, IssueValue, line)
	return swtele.Opt[float64]{}
}

// KiB converts a whole device memory count to bytes without wrapping.
func (d *Doc) KiB(line *parse.Line, text string) swtele.Opt[uint64] {
	if n := Uint(text); n.OK && n.V <= math.MaxUint64/1024 {
		return swtele.Some(n.V * 1024)
	}
	d.Degrade(swtele.DimMemory, IssueValue, line)
	return swtele.Opt[uint64]{}
}

// MiB converts decimal memory readings to whole bytes.
func (d *Doc) MiB(line *parse.Line, text string) swtele.Opt[uint64] {
	if v := decimal(text); v.OK && v.V >= 0 && v.V < 1<<44 {
		return swtele.Some(uint64(v.V * (1 << 20)))
	}
	d.Degrade(swtele.DimMemory, IssueValue, line)
	return swtele.Opt[uint64]{}
}
