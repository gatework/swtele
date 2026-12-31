// Package nxos decodes Cisco NX-OS command outputs into the swtele device
// model. show interface is decoded first and is the master interface
// list; the status, counters and transceiver tables enrich it.
package nxos

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

// Commands.
const (
	cmdVersion     = "show version"
	cmdInterface   = "show interface"
	cmdStatus      = "show interface status"
	cmdDescription = "show interface description"
	cmdErrDisabled = "show interface status err-disabled"
	cmdIPBrief     = "show ip interface brief vrf all"
	cmdCounters    = "show interface counters"
	cmdErrors      = "show interface counters errors"
	cmdTransceiver = "show interface transceiver details"
	cmdPortChannel = "show port-channel summary"
	cmdResources   = "show system resources"
	cmdEnvironment = "show environment"
	cmdOSPF        = "show ip ospf neighbors vrf all"
	cmdBGP         = "show bgp vrf all all summary"
	cmdARP         = "show ip arp vrf all"
	cmdMAC         = "show mac address-table"
	cmdLog         = "show logging last 100"
	cmdLLDP        = "show lldp neighbors detail"
	cmdCDP         = "show cdp neighbors detail"
)

type state struct {
	dev      *swtele.Device
	minLinks map[string]swtele.Opt[int]
	loc      *time.Location
}

var steps = []clidoc.Step[*state]{
	clidoc.NewVersionStep(cmdVersion, decodeVersion),
	clidoc.NewStep(cmdInterface, decodeInterface, swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates, swtele.DimFlap, swtele.DimAddresses),
	clidoc.NewStep(cmdDescription, decodeDescription, swtele.DimInterfaces),
	clidoc.NewStep(cmdStatus, decodeStatus, swtele.DimInterfaces),
	clidoc.NewStep(cmdErrDisabled, decodeErrDisabled, swtele.DimInterfaces),
	clidoc.NewStep(cmdIPBrief, decodeIPBrief, swtele.DimAddresses),
	clidoc.NewStep(cmdCounters, decodeCounters, swtele.DimCounters),
	clidoc.NewStep(cmdErrors, decodeErrors, swtele.DimCounters),
	clidoc.NewStep(cmdTransceiver, decodeTransceiver, swtele.DimOptics, swtele.DimOpticsInv),
	{Command: cmdPortChannel, DecodeContext: decodePortChannel, Dims: []evidence.Dimension{swtele.DimAggregates}},
	// Additional switch tables are for offline replay only.
	clidoc.NewStep("show lacp interface", decodeLACP, swtele.DimAggregates),
	clidoc.NewStep("show interface trunk", func(d *clidoc.Doc, st *state) {
		d.CiscoTrunk(func(name string) *swtele.Interface { return port(st, name) })
	}, swtele.DimInterfaces),
	clidoc.NewStep("show spanning-tree", func(d *clidoc.Doc, st *state) { d.CiscoSpanningTree(&st.dev.L2.STP, longName) }, swtele.DimSTP),
	clidoc.NewStep("show spanning-tree mst configuration", func(d *clidoc.Doc, st *state) { d.MSTConfiguration(&st.dev.L2.STP, false) }, swtele.DimSTP),
	clidoc.NewStep(cmdResources, decodeResources, swtele.DimCPU, swtele.DimMemory),
	clidoc.NewStep(cmdEnvironment, decodeEnvironment, swtele.DimEnvironment),
	clidoc.NewStep("show ip route", decodeRoutes, swtele.DimForwarding),
	clidoc.NewStep("show ipv6 route", decodeRoutes, swtele.DimForwarding),
	clidoc.NewStep("show ip route vrf all", decodeRoutes, swtele.DimForwarding),
	clidoc.NewStep("show ipv6 route vrf all", decodeRoutes, swtele.DimForwarding),
	clidoc.NewStep(cmdOSPF, decodeOSPF, swtele.DimOSPF),
	clidoc.NewStep(cmdBGP, decodeBGP, swtele.DimBGP),
	clidoc.NewStep(cmdARP, decodeARP, swtele.DimARP),
	clidoc.NewStep(cmdMAC, decodeMAC, swtele.DimMAC),
	clidoc.NewStep(cmdLog, decodeLog, swtele.DimLogs),
	clidoc.NewStep(cmdLLDP, decodeLLDP, swtele.DimNeighbors),
	clidoc.NewStep(cmdCDP, decodeCDP, swtele.DimNeighbors),
	clidoc.NewStep("show clock", decodeClock, swtele.DimClock),
	clidoc.NewStep("show ntp peer-status", decodeNTP, swtele.DimNTP),
	clidoc.NewStep("show ipv6 route summary vrf all", decodeRouteSummary, swtele.DimRouteSummary),
	clidoc.NewStep("show ip route summary vrf all", decodeRouteSummary, swtele.DimRouteSummary),
	clidoc.NewStep("show vrf", decodeVRFs, swtele.DimVRFs),
	clidoc.NewStep("show ip route 0.0.0.0/0 vrf all", decodeDefaultPrefix, swtele.DimRoutePrefixes),
}

// Options tune decoding.
type Options struct {
	// Location is the device clock's zone. Nil means UTC+8.
	Location *time.Location
	// OnOutput receives each decoded command's status, for diagnostics.
	OnOutput clidoc.Observer
}

// Decode builds the device model from the outputs of one capture.
func Decode(ctx context.Context, id device.Device, c capture.Capture, o Options) (*swtele.Device, error) {
	loc := clidoc.DeviceLocation(o.Location)
	dev := swtele.New(id, c.RecordedAt())
	newState := func(d *swtele.Device) *state { return &state{dev: d, loc: loc} }
	if err := clidoc.Run(ctx, dev, c, steps, newState, o.OnOutput); err != nil {
		return nil, fmt.Errorf("nxos: %w", err)
	}
	for _, a := range dev.Aggregates {
		for _, m := range a.Members {
			if i := dev.Interfaces.Get(m.Port); i != nil {
				i.Aggregate = a.Name
			}
		}
	}
	return dev, nil
}

// Commands returns every command the decoder understands, in order.
func Commands() []string { return clidoc.Commands(steps) }

// Feeds returns the dimensions command feeds.
func Feeds(command string) []evidence.Dimension { return clidoc.Feeds(steps, command) }

var shortName = regexp.MustCompile(`^([A-Za-z-]+)(\d.*)$`)

// longName expands table abbreviations (Eth1/1, Po101, Lo0) to the names
// of show interface.
func longName(name string) string {
	name = swtele.CleanName(name)
	m := shortName.FindStringSubmatch(name)
	if m == nil {
		return name
	}
	switch strings.ToLower(m[1]) {
	case "eth":
		return "Ethernet" + m[2]
	case "po":
		return "port-channel" + m[2]
	case "lo":
		return "loopback" + m[2]
	case "vlan":
		return "Vlan" + m[2]
	}
	return name
}

func port(st *state, name string) *swtele.Interface {
	i := st.dev.Interfaces.Ensure(longName(name))
	if i.Kind == swtele.KindUnknown {
		i.Kind = kindOf(i.Name)
	}
	return i
}

func kindOf(name string) swtele.Kind {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "port-channel"):
		return swtele.KindAggregate
	case strings.HasPrefix(n, "vlan"):
		return swtele.KindSVI
	case strings.HasPrefix(n, "loopback"):
		return swtele.KindLoopback
	case strings.HasPrefix(n, "mgmt"):
		return swtele.KindMgmt
	case strings.HasPrefix(n, "nve"), strings.HasPrefix(n, "tunnel"):
		return swtele.KindTunnel
	case strings.HasPrefix(n, "ethernet"):
		return swtele.KindPhysical
	}
	return swtele.KindVirtual
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

func fill[T any](dst *swtele.Opt[T], v swtele.Opt[T]) {
	if !dst.OK {
		*dst = v
	}
}
