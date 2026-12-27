// Package vendors dispatches a capture to the decoder of its platform.
package vendors

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/alteon"
	"github.com/gatework/swtele/vendors/comware"
	"github.com/gatework/swtele/vendors/hillstone"
	"github.com/gatework/swtele/vendors/internal/clidoc"
	"github.com/gatework/swtele/vendors/ios"
	"github.com/gatework/swtele/vendors/nxos"
	"github.com/gatework/swtele/vendors/panos"
)

// Decoder names.
const (
	Comware   = "comware"
	NXOS      = "nxos"
	Hillstone = "hillstone"
	Alteon    = "alteon"
	PANOS     = "panos"
	IOS       = "ios"
)

// ErrUnsupported reports a platform without a decoder.
var ErrUnsupported = errors.New("vendors: unsupported platform")

// aliases maps inventory and decoder names to the registered transport driver.
var aliases = map[string]string{
	"h3c": "h3c", "h3c_wireless": "h3c_wireless", "hp_comware": "h3c", Comware: "h3c",
	"cisco_nxos": "cisco_nxos", NXOS: "cisco_nxos",
	Hillstone: Hillstone, "stoneos": Hillstone,
	"radware": "radware", Alteon: "radware",
	"palo_alto": "palo_alto", PANOS: "palo_alto",
	"cisco_ios": "cisco_ios", "cisco_xe": "cisco_ios", IOS: "cisco_ios",
}

var decoders = map[string]string{
	"h3c": Comware, "h3c_wireless": Comware, "cisco_nxos": NXOS,
	Hillstone: Hillstone, "radware": Alteon, "palo_alto": PANOS, "cisco_ios": IOS,
}

// DriverPlatform returns the canonical net-connector transport key for a
// supported inventory name. The stored identity keeps its original platform.
func DriverPlatform(platform string) string {
	return aliases[strings.ToLower(strings.TrimSpace(platform))]
}

// OutputReport summarizes one raw response. Index is its zero-based position
// in the input capture, including earlier responses to a repeated command.
type OutputReport = clidoc.OutputReport

// Options tune decoding.
type Options struct {
	// Location is the zone of device clocks that print no offset.
	Location *time.Location
	// OnOutput receives a text-free diagnostic for every raw response.
	OnOutput clidoc.Observer
}

// Resolve returns the decoder name for a platform key, or detects it from
// the commands of the capture when the platform is unknown.
func Resolve(platform string, c capture.Capture) (string, bool) {
	if name := platformName(platform); name != "" {
		return name, true
	}
	// Infer only from the last response, matching the decoder. A failed
	// probe can name a different OS and contradictory signatures must not
	// be resolved by the order of a switch statement.
	seen := make(map[string]bool)
	var name string
	for _, out := range slices.Backward(c.Outputs) {
		if seen[out.Command] {
			continue
		}
		seen[out.Command] = true
		if !out.OK() || out.Identity == evidence.IdentityMismatch || clidoc.RejectedOutput(out) {
			continue
		}
		candidate, ambiguous := identify(out)
		if ambiguous || candidate != "" && name != "" && candidate != name {
			return "", false
		}
		if candidate != "" {
			name = candidate
		}
	}
	return name, name != ""
}

// identify returns the decoder and whether one answer contains conflicting signatures.
func identify(out capture.Output) (string, bool) {
	switch out.Command {
	case "show port-channel summary", "show interface transceiver details":
		return NXOS, false
	case "display ip routing-table", "display ip routing-table all-routes", "display ipv6 routing-table", "display interface brief", "display interface":
		return Comware, false
	case "show statistics-set predef_if_bw current":
		return Hillstone, false
	case "/info/l3/route/dump", "/info/sys/general", "/info/link":
		return Alteon, false
	case "show routing fib", "show counter interface all", "show interface all":
		return PANOS, false
	case "show etherchannel summary", "show interfaces":
		return IOS, false
	case "display version", "show version", "show system info":
		return identifyLines(out.Raw, func(line string) string { return versionPlatform(out.Command, line) })
	}
	if ios.RecognizesLookup(out.Command, out.Raw) {
		return IOS, false
	}
	fields := strings.Fields(out.Command)
	if len(fields) < 3 || fields[0] != "show" || (fields[1] != "ip" && fields[1] != "ipv6") || fields[2] != "route" {
		return "", false
	}
	if len(fields) != 3 && !(len(fields) == 5 && (fields[3] == "vrf" || fields[3] == "vrouter")) {
		return "", false
	}
	return identifyLines(out.Raw, routePlatform)
}

func identifyLines(raw string, signature func(string) string) (string, bool) {
	var name string
	for line := range strings.SplitSeq(raw, "\n") {
		if candidate := signature(strings.TrimSpace(line)); candidate != "" {
			if name != "" && candidate != name {
				return "", true
			}
			name = candidate
		}
	}
	return name, false
}

func versionPlatform(cmd, text string) string {
	switch {
	case cmd == "display version" && comware.RecognizesVersion(text):
		return Comware
	case cmd == "show version" && (strings.HasPrefix(text, "Cisco Nexus Operating System") || strings.HasPrefix(text, "NXOS: version ")):
		return NXOS
	case cmd == "show version" && ios.RecognizesVersion(text):
		return IOS
	case cmd == "show version" && hillstone.RecognizesVersion(text):
		return Hillstone
	case cmd == "show system info" && strings.HasPrefix(text, "sw-version: "):
		return PANOS
	}
	return ""
}

// IOS, NX-OS and StoneOS share show ip route. Identify the syntax from a table header.
func routePlatform(s string) string {
	switch {
	case strings.HasPrefix(s, "Routing Table for Virtual Router <") && strings.HasSuffix(s, ">"):
		return Hillstone
	case strings.HasPrefix(s, `IP Route Table for VRF "`), strings.HasPrefix(s, `IPv6 Routing Table for VRF "`):
		return NXOS
	case strings.HasPrefix(s, "Gateway of last resort is "), strings.HasPrefix(s, "IPv6 Routing Table - "):
		return IOS
	}
	return ""
}

func platformName(platform string) string {
	return decoders[DriverPlatform(platform)]
}

// Decode builds the device model of one capture.
func Decode(ctx context.Context, id device.Device, c capture.Capture, o Options) (*swtele.Device, error) {
	name, ok := Resolve(id.Platform, c)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnsupported, id.Platform)
	}
	var (
		dev *swtele.Device
		err error
	)
	switch name {
	case Comware:
		dev, err = comware.Decode(ctx, id, c, comware.Options{Location: o.Location, OnOutput: o.OnOutput})
	case NXOS:
		dev, err = nxos.Decode(ctx, id, c, nxos.Options{Location: o.Location, OnOutput: o.OnOutput})
	case Hillstone:
		dev, err = hillstone.Decode(ctx, id, c, hillstone.Options{Location: o.Location, OnOutput: o.OnOutput})
	case Alteon:
		dev, err = alteon.Decode(ctx, id, c, alteon.Options{Location: o.Location, OnOutput: o.OnOutput})
	case PANOS:
		dev, err = panos.Decode(ctx, id, c, panos.Options{Location: o.Location, OnOutput: o.OnOutput})
	case IOS:
		dev, err = ios.Decode(ctx, id, c, ios.Options{Location: o.Location, OnOutput: o.OnOutput})
	}
	if err != nil {
		return nil, fmt.Errorf("vendors: %w", err)
	}
	if dev.Identity.Platform == "" {
		dev.Identity.Platform = name
	} else if platformName(dev.Identity.Platform) == "" {
		dev.DetectedPlatform = name
	}
	if dev.System.Hostname == "" {
		dev.System.Hostname = Hostname(c.Prompt)
		if name == PANOS {
			dev.System.Hostname = panos.Hostname(c.Prompt)
		}
	}
	return dev, nil
}

// Hostname derives the device name from its CLI prompt: "<sw1>",
// "[sw1]", "sw1#" and "sw1(M)#" all name sw1.
func Hostname(prompt string) string { return capture.PromptHostname(prompt) }

// Commands returns the commands a decoder understands.
func Commands(name string) []string {
	switch platformName(name) {
	case Comware:
		return comware.Commands()
	case NXOS:
		return nxos.Commands()
	case Hillstone:
		return hillstone.Commands()
	case Alteon:
		return alteon.Commands()
	case PANOS:
		return panos.Commands()
	case IOS:
		return ios.Commands()
	}
	return nil
}

// DecoderCommandsFor includes historical command spellings that can be read
// from a capture even when they are not enabled for online collection.
func DecoderCommandsFor(platform string, dims []evidence.Dimension) []string {
	name := platformName(platform)
	var commands []string
	for _, cmd := range Commands(name) {
		if slices.ContainsFunc(feeds(name, cmd), func(dim evidence.Dimension) bool { return slices.Contains(dims, dim) }) {
			commands = append(commands, cmd)
		}
	}
	return commands
}

// feeds returns the dimensions a command of decoder name feeds.
func feeds(name, command string) []evidence.Dimension {
	switch name {
	case Comware:
		return comware.Feeds(command)
	case NXOS:
		return nxos.Feeds(command)
	case Hillstone:
		return hillstone.Feeds(command)
	case Alteon:
		return alteon.Feeds(command)
	case PANOS:
		return panos.Feeds(command)
	case IOS:
		return ios.Feeds(command)
	}
	return nil
}

// Overlay reads the configuration text of dev, backed up at at, into
// dev.Config with the decoder of its platform.
func Overlay(ctx context.Context, dev *swtele.Device, text string, at time.Time) error {
	name := platformName(dev.Identity.Platform)
	if name == "" {
		name = dev.DetectedPlatform
	}
	var err error
	switch name {
	case Comware:
		err = comware.Overlay(ctx, dev, text, at)
	case NXOS:
		err = nxos.Overlay(ctx, dev, text, at)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupported, dev.Identity.Platform)
	}
	if err != nil {
		return fmt.Errorf("vendors: %w", err)
	}
	return nil
}
