package bootstrap

import (
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/vendors"
)

type platformPlan struct {
	runtime     []string
	reader      driver.ConfigReader
	config      []string
	conditional []vendors.DependentRead
	byDim       map[evidence.Dimension][]string
	feeds       map[string][]evidence.Dimension
	dims        []evidence.Dimension
}

const discoverModel = "<from-version>"

type planKey struct {
	driver string
	extra  bool
	model  string
}

var nativeProfiles = sync.OnceValue(func() map[planKey]*platformPlan {
	profiles := map[planKey]*platformPlan{}
	for _, alias := range vendors.Platforms() {
		for _, extra := range []bool{false, true} {
			key := planKey{driver: vendors.DriverPlatform(alias), extra: extra}
			if profiles[key] == nil {
				profiles[key] = buildNativeProfile(key)
				for _, read := range vendors.DependentReads(key.driver) {
					if len(read.ExceptModels) > 0 {
						unknown := key
						unknown.model = discoverModel
						if profiles[unknown] == nil {
							profiles[unknown] = buildNativeProfile(unknown)
						}
					}
					for _, model := range read.ExceptModels {
						modelKey := key
						modelKey.model = model
						if profiles[modelKey] == nil {
							profiles[modelKey] = buildNativeProfile(modelKey)
						}
					}
				}
			}
		}
	}
	return profiles
})

func nativeProfile(platform string, extra bool) *platformPlan {
	return nativeProfiles()[planKey{driver: vendors.DriverPlatform(platform), extra: extra}]
}

func nativeMemberProfile(d device.Device, extra bool) *platformPlan {
	key := planKey{driver: vendors.DriverPlatform(d.Platform), extra: extra}
	if strings.TrimSpace(d.Model) == "" {
		key.model = discoverModel
		if plan := nativeProfiles()[key]; plan != nil {
			return plan
		}
	}
	for token := range strings.FieldsSeq(strings.ToUpper(d.Model)) {
		key.model = token
		if plan := nativeProfiles()[key]; plan != nil {
			return plan
		}
	}
	return nativeProfile(d.Platform, extra)
}

func buildNativeProfile(key planKey) *platformPlan {
	p := &platformPlan{runtime: vendors.Profile(key.driver, key.extra), conditional: slices.Clone(vendors.DependentReads(key.driver))}
	p.conditional = slices.DeleteFunc(p.conditional, func(probe vendors.DependentRead) bool {
		excluded := slices.Contains(probe.ExceptModels, key.model)
		if !excluded && (key.model != discoverModel || len(probe.ExceptModels) == 0) {
			return false
		}
		p.runtime = slices.DeleteFunc(p.runtime, func(cmd string) bool { return cmd == probe.Command })
		return excluded
	})
	for _, read := range p.conditional {
		if read.AfterRuntime {
			if i := slices.Index(p.runtime, read.Command); i >= 0 {
				p.runtime = append(slices.Delete(p.runtime, i, i+1), read.Command)
			}
		}
	}
	p.byDim = map[evidence.Dimension][]string{}
	p.feeds = map[string][]evidence.Dimension{}
	allDims := map[evidence.Dimension]bool{}
	for _, cmd := range p.runtime {
		feeding := vendors.CommandDimensions(key.driver, cmd)
		p.feeds[cmd] = feeding
		for _, dim := range feeding {
			p.byDim[dim] = append(p.byDim[dim], cmd)
			allDims[dim] = true
		}
	}
	for _, read := range p.conditional {
		for _, dim := range vendors.CommandDimensions(key.driver, read.Command) {
			allDims[dim] = true
		}
	}
	p.dims = slices.Sorted(maps.Keys(allDims))
	if reg, err := collectionDrivers(); err == nil {
		if drv, err := reg.Lookup(key.driver); err == nil {
			p.reader, _ = driver.As[driver.ConfigReader](drv)
			if p.reader != nil {
				for _, step := range p.reader.ConfigSteps() {
					p.config = append(p.config, step.Text)
				}
			}
		}
	}
	return p
}

// Plan lists exactly the unconditional and conditional reads used by full collection.
func (c *collector) Plan(d device.Device, previous *swtele.Device) workflow.NativePlan {
	p := nativeMemberProfile(d, c.extra)
	if p == nil {
		return workflow.NativePlan{}
	}
	out := workflow.NativePlan{Commands: slices.Clone(p.runtime), ConfigCommands: slices.Clone(p.config)}
	for _, probe := range p.conditional {
		if !slices.Contains(p.runtime, probe.Command) {
			out.Conditional = append(out.Conditional, probe.Command)
		}
	}
	if previous != nil && cache.DeviceKey(d, d.Labels["view"]) == cache.DeviceKey(previous.Identity, previous.Identity.Labels["view"]) {
		out.PreviouslyApplicable = vendors.PreviouslyApplicableReads(previous, p.runtime)
	}
	return out
}
