package vendors

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
)

type routeFeatures struct {
	bgp, ipv6, bgpIPv6 bool
	vrfs               []string
	families           map[string][]string
	model              string
}

// Only complete CLI tokens can become command arguments. Multitoken and
// metacharacter-bearing names remain visible in the decoded VRF inventory.
var instanceToken = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}$`)

func (f *routeFeatures) instance(name string) {
	if name != "default" && instanceToken.MatchString(name) {
		f.vrfs = append(f.vrfs, name)
	}
}

func configuredFeatures(platform, text string) routeFeatures {
	var f routeFeatures
	for line := range strings.SplitSeq(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch {
		case fields[0] == "ipv6" && (fields[1] == "unicast-routing" || fields[1] == "address" || fields[1] == "enable" || fields[1] == "route" || fields[1] == "route-static"):
			f.ipv6 = true
		case fields[0] == "address-family" && (fields[1] == "ipv6" || fields[1] == "vpnv6"):
			f.ipv6 = true
			f.bgpIPv6 = true
		case fields[0] == "bgp" && (platform == "h3c" || platform == "h3c_wireless") || fields[0] == "router" && fields[1] == "bgp":
			f.bgp = true
		case len(fields) == 3 && fields[0] == "ip" && (fields[1] == "vpn-instance" || fields[1] == "vrf"):
			f.instance(fields[2])
		case len(fields) == 3 && fields[0] == "vrf" && (fields[1] == "definition" || fields[1] == "context"):
			f.instance(fields[2])
		}
	}
	return f
}

func (f *routeFeatures) enabled(feature string) bool {
	switch feature {
	case "bgp":
		return f.bgp
	case "bgp_ipv6":
		return f.bgp && f.bgpIPv6
	case "ipv6":
		return f.ipv6
	case "vrf":
		return len(f.vrfs) > 0
	}
	return false
}

func (f *routeFeatures) expand(platform string, enabled []string) []string {
	slices.Sort(f.vrfs)
	f.vrfs = slices.Compact(f.vrfs)
	var out []string
	for _, read := range DependentReads(platform) {
		if slices.Contains(enabled, read.Command) {
			continue
		}
		if len(read.ExceptModels) > 0 {
			if !modelExcluded(f.model, read.ExceptModels) {
				out = append(out, read.Command)
			}
			continue
		}
		if !f.enabled(read.Feature) {
			continue
		}
		if strings.Contains(read.Command, "{vrf}") {
			for _, name := range f.vrfs {
				if families := f.families[name]; len(families) > 0 {
					family := "ipv4"
					if read.Feature == "ipv6" {
						family = "ipv6"
					}
					if !slices.Contains(families, family) {
						continue
					}
				}
				out = append(out, strings.ReplaceAll(read.Command, "{vrf}", name))
			}
		} else {
			out = append(out, read.Command)
		}
	}
	return out
}

func discoveredFeatures(ctx context.Context, d device.Device, raw capture.Capture, f *routeFeatures) error {
	probes := capture.Capture{Host: d.Mgmt}
	needModel := d.Model == "" && slices.ContainsFunc(DependentReads(d.Platform), func(read DependentRead) bool { return len(read.ExceptModels) > 0 })
	for _, o := range raw.Outputs {
		dims := CommandDimensions(d.Platform, o.Command)
		if slices.Contains(dims, swtele.DimVRFs) || needModel && slices.Contains(dims, swtele.DimVersion) {
			probes.Outputs = append(probes.Outputs, o)
		}
	}
	if probes.Empty() {
		return nil
	}
	observed, err := Decode(ctx, d, probes, Options{})
	if err != nil {
		return err
	}
	f.observeVRFs(observed)
	if f.model == "" && observed.Coverage.Status(swtele.DimVersion).Usable() {
		f.model = observed.System.Model
	}
	return nil
}

func (f *routeFeatures) observeVRFs(model *swtele.Device) {
	if model.Coverage.Status(swtele.DimVRFs).Usable() {
		for _, v := range model.L3.VRFs {
			f.instance(v.Name)
			if len(v.Families) > 0 {
				if f.families == nil {
					f.families = map[string][]string{}
				}
				f.families[v.Name] = v.Families
				f.ipv6 = f.ipv6 || slices.Contains(v.Families, "ipv6")
			}
		}
	}
}

// DependentCommands expands the driver's verified reads from this device's
// running configuration and the VRFs explicitly reported in this round.
func DependentCommands(ctx context.Context, d device.Device, text string, raw capture.Capture, enabled []string) ([]string, error) {
	if len(DependentReads(d.Platform)) == 0 {
		return nil, nil
	}
	f := configuredFeatures(DriverPlatform(d.Platform), text)
	f.model = d.Model
	if err := discoveredFeatures(ctx, d, raw, &f); err != nil {
		return nil, err
	}
	return f.expand(d.Platform, enabled), nil
}

// PreviouslyApplicableReads describes conditional commands implied by a past
// model for offline previews. Execution uses current-round discovery instead.
func PreviouslyApplicableReads(previous *swtele.Device, enabled []string) []string {
	features := routeFeatures{model: previous.System.Model}
	if features.model == "" {
		features.model = previous.Identity.Model
	}
	features.observeVRFs(previous)
	for _, table := range previous.L3.Forwarding {
		if table.Coverage.Usable() && table.Family == "ipv6" && len(table.Entries) > 0 {
			features.ipv6 = true
		}
	}
	for _, peer := range previous.L3.Peers {
		if peer.Proto == swtele.ProtoBGP {
			features.bgp = true
			features.bgpIPv6 = features.bgpIPv6 || peer.Family == "ipv6"
		}
	}
	return features.expand(previous.Identity.Platform, enabled)
}

// ValidInstance reports whether a discovered name is one safe CLI routing-instance token.
func ValidInstance(name string) bool { return instanceToken.MatchString(name) }

func modelExcluded(model string, except []string) bool {
	for token := range strings.FieldsSeq(strings.ToUpper(model)) {
		if slices.Contains(except, token) {
			return true
		}
	}
	return false
}
