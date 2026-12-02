package catalog

import "github.com/gatework/netops/device"

// DeviceFields maps editable scalar inventory field names to their values.
func DeviceFields(d *device.Device) map[string]*string {
	return map[string]*string{"id": &d.ID, "name": &d.Name, "platform": &d.Platform, "model": &d.Model, "vendor": &d.Vendor, "version": &d.Version, "site": &d.Site, "role": &d.Role}
}
