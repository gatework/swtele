package panos

import (
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/facts"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

// Operational and content-package fields accompanying the running PAN-OS release.
var systemInfoField = regexp.MustCompile(`^(?:(?:app|av|threat|wildfire|wf-private|device-dictionary|global-protect-clientless-vpn` +
	`|global-protect-datafile)-(?:version|release-date)|global-protect-client-package-version|time` +
	`|ip-address|public-ip-address|ipv6-address|ipv6-link-local-address|netmask` +
	`|(?:ipv6-)?default-gateway|ip6?-assignment|mac-address|base_mac|mac_count|family` +
	`|platform-family|cloud-mode|multi-vsys|operational-mode|advanced-routing` +
	`|device-certificate-status|dlp|duplicate-ip|logdb-version|url-db|url-filtering-version` +
	`|vpn-disable-mode|wildfire-rt|zero-touch-provisioning)$`)

func decodeSystemInfo(doc *clidoc.Doc, st *state) {
	var f facts.Facts
	for _, l := range doc.Lines {
		key, val, ok := strings.Cut(strings.TrimSpace(l.Text), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "hostname":
			f.Hostname = val
		case "model":
			f.Model = val
		case "serial":
			f.Serial = val
		case "sw-version":
			f.Version = val
		case "uptime":
			f.Uptime = val
		default:
			if !systemInfoField.MatchString(key) {
				continue
			}
		}
		doc.Mark(l)
	}
	doc.RecordVersion(&st.dev.System, f)
}
