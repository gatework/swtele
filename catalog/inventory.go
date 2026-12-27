package catalog

import (
	"slices"

	"github.com/gatework/netops/v2/device"
)

type scalarField struct {
	name  string
	value *string
}

func scalarFields(d *device.Device) [8]scalarField {
	return [...]scalarField{
		{"id", &d.ID}, {"name", &d.Name}, {"platform", &d.Platform}, {"model", &d.Model},
		{"vendor", &d.Vendor}, {"version", &d.Version}, {"site", &d.Site}, {"role", &d.Role},
	}
}

// DeviceFields maps editable scalar inventory field names to their values.
func DeviceFields(d *device.Device) map[string]*string {
	fields := scalarFields(d)
	out := make(map[string]*string, len(fields))
	for _, field := range fields {
		out[field.name] = field.value
	}
	return out
}

// MergeDeviceFields applies supplied scalar values and explicit empty overrides.
func MergeDeviceFields(dst, src *device.Device, overrides []string) {
	target := scalarFields(dst)
	for i, field := range scalarFields(src) {
		if *field.value != "" || slices.Contains(overrides, field.name) {
			*target[i].value = *field.value
		}
	}
}
