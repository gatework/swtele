// Package corpus_test validates the fleet through the normal decoder and
// prints only declared command families, issue codes and aggregate counts.
package corpus_test

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/snapshot"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
	"github.com/gatework/swtele/vendors"
)

var platforms = []string{vendors.Alteon, vendors.Comware, vendors.Hillstone, vendors.IOS, vendors.NXOS, vendors.PANOS}

// The reference corpus contains these prompt-only responses. Keep them visible
// as partial evidence. Any additional omissions or unrecognized syntax fail
// the gate, including in a previously affected command.
var emptyBodyCeiling = map[string]map[string]int{
	vendors.Comware:   {"display ospf peer": 2, "display ip vpn-instance": 11, "display ip routing-table 0.0.0.0 0": 1},
	vendors.Hillstone: {"show ip ospf neighbor": 20, "show statistics-set predef_if_bw current": 1},
	vendors.IOS:       {"show interfaces status err-disabled": 1, "show bgp ipv6 unicast summary": 1},
	vendors.NXOS:      {"show port-channel summary": 41},
}

type counts struct{ complete, partial, emptyBody, failed, unknown, unparsed int }

func (c *counts) observe(r vendors.OutputReport) {
	//nolint:exhaustive // not_requested and unset cannot account for an output
	switch r.Status {
	case evidence.StatusComplete:
		c.complete++
	case evidence.StatusPartial:
		c.partial++
		if len(r.Issues) == 1 && r.Issues["empty_body"] == 1 && r.Unparsed == 0 && r.Family != "" {
			c.emptyBody++
		}
	case evidence.StatusFailed:
		c.failed++
	}
	if r.Family == "" && r.Status != evidence.StatusFailed {
		c.unknown++
	}
	c.unparsed += r.Unparsed
}

type commandEvidence struct {
	counts
	failures map[failure.Code]int
}

type vendorStats struct {
	counts
	failures               map[failure.Code]int
	devices, raw, reported int
	defaults               map[string]*commandEvidence
	families               map[string]*counts
	issues                 map[string]int
}

func (s *vendorStats) observe(command string, r vendors.OutputReport) {
	if entry := s.defaults[command]; entry != nil {
		entry.observe(r)
		if r.Failure != failure.CodeUnset {
			entry.failures[r.Failure]++
		}
	}

	s.reported++
	if r.Failure != failure.CodeUnset {
		s.failures[r.Failure]++
	}
	s.counts.observe(r)
	family := r.Family
	if family == "" {
		family = "<unregistered>"
	}
	if s.families[family] == nil {
		s.families[family] = new(counts)
	}
	s.families[family].observe(r)
	for code, count := range r.Issues {
		s.issues[code] += count
	}
}

// Log only declared commands, including commands handled by a prefix decoder.
func (s *vendorStats) profileReport(t *testing.T, platform string) {
	t.Helper()
	dims := vendors.ProfileDimensions(platform, false)
	for _, command := range vendors.Profile(platform, false) {
		r := s.defaults[command]
		var feeds []evidence.Dimension
		for _, dim := range dims {
			if slices.Contains(vendors.CommandsFor(platform, []evidence.Dimension{dim}, false), command) {
				feeds = append(feeds, dim)
			}
		}
		t.Logf("profile %s %s dims=%v complete=%d partial=%d failed=%d failures=%v", platform, command, feeds, r.complete, r.partial, r.failed, r.failures)
	}
}

func TestPrivateCorpus(t *testing.T) {
	root := os.Getenv("SWTELE_CORPUS")
	if root == "" {
		t.Skip("SWTELE_CORPUS not set")
	}
	want := platforms
	if v := os.Getenv("SWTELE_VENDOR"); v != "" {
		if !slices.Contains(platforms, v) {
			t.Fatal("unsupported vendor selection")
		}
		want = []string{v}
	}
	stats := map[string]*vendorStats{}
	for _, v := range want {
		defaults := map[string]*commandEvidence{}
		for _, command := range vendors.Profile(v, false) {
			defaults[command] = &commandEvidence{failures: map[failure.Code]int{}}
		}
		stats[v] = &vendorStats{defaults: defaults, families: map[string]*counts{}, issues: map[string]int{}, failures: map[failure.Code]int{}}
	}
	devs := load(t, root, stats)
	for _, v := range want {
		s := stats[v]
		s.profileReport(t, v)
		t.Logf("%s devices=%d raw=%d reported=%d complete=%d partial=%d failed=%d unknown=%d unparsed=%d issues=%v failures=%v",
			v, s.devices, s.raw, s.reported, s.complete, s.partial, s.failed, s.unknown, s.unparsed, s.issues, s.failures)
		for _, family := range slices.Sorted(maps.Keys(s.families)) {
			r := s.families[family]
			if r.emptyBody > emptyBodyCeiling[v][family] {
				t.Errorf("%s %s missing bodies=%d exceeds reviewed count=%d", v, family, r.emptyBody, emptyBodyCeiling[v][family])
			}
			t.Logf("%s %s complete=%d partial=%d empty_body=%d failed=%d unknown=%d unparsed=%d", v, family, r.complete, r.partial, r.emptyBody, r.failed, r.unknown, r.unparsed)
		}
		knownFailures := 0
		for _, n := range s.failures {
			knownFailures += n
		}
		if s.devices == 0 || s.raw == 0 || s.raw != s.reported || s.raw != s.complete+s.partial+s.failed ||
			s.failed != knownFailures || s.partial != s.emptyBody || s.unknown+s.unparsed != 0 {
			t.Errorf("%s corpus coverage incomplete", v)
		}
	}
	checkTimeIndex(t, root, devs)
	runLedger(t, devs)
}

func load(t *testing.T, root string, stats map[string]*vendorStats) []*swtele.Device {
	t.Helper()
	source, err := snapshot.Open(root)
	if err != nil {
		t.Fatal("corpus directory unreadable")
	}
	dirs, err := os.ReadDir(root)
	if err != nil {
		t.Fatal("corpus directory unreadable")
	}
	var devs []*swtele.Device
	var unreadable, unresolved, empty, decodeErrors, accountingErrors, orphaned int
	loc := time.FixedZone("UTC+8", 8*3600)
	for _, dir := range dirs {
		addr, err := netip.ParseAddr(dir.Name())
		if !dir.IsDir() || err != nil {
			continue
		}
		path := filepath.Join(root, dir.Name())
		c, err := source.Load(t.Context(), addr)
		switch {
		case err != nil:
			unreadable++
			continue
		case c.Empty():
			empty++
			continue
		}
		name, ok := vendors.Resolve("", c)
		if !ok {
			unresolved++
			continue
		}
		s := stats[name]
		if s == nil {
			continue
		}
		lost, err := orphanedOutputs(path)
		if err != nil {
			unreadable++
			continue
		}
		orphaned += lost
		before := s.reported
		s.devices++
		s.raw += len(c.Outputs)
		seen := make([]bool, len(c.Outputs))
		dev, err := vendors.Decode(t.Context(), device.Device{Platform: name, Mgmt: addr}, c, vendors.Options{Location: loc, OnOutput: func(r vendors.OutputReport) {
			if r.Index < 0 || r.Index >= len(seen) || seen[r.Index] {
				t.Error("invalid or duplicate capture index in decoder report")
				return
			}
			seen[r.Index] = true
			s.observe(c.Outputs[r.Index].Command, r)
		}})
		if err != nil {
			decodeErrors++
			continue
		}
		if before+len(c.Outputs) != s.reported {
			accountingErrors++
		}
		devs = append(devs, dev)
	}
	if unreadable+unresolved+empty+decodeErrors+accountingErrors+orphaned > 0 {
		t.Errorf("unreadable=%d unresolved=%d empty=%d decode_errors=%d output_count_mismatches=%d orphan_outputs=%d", unreadable, unresolved, empty, decodeErrors, accountingErrors, orphaned)
	}
	return devs
}

// The snapshot reader enumerates sidecars. An output without its sidecar
// must also fail the gate, since it has no command to dispatch.
func orphanedOutputs(dir string) (int, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	sidecars := make(map[string]bool)
	for _, f := range files {
		if base, ok := strings.CutSuffix(f.Name(), ".json"); ok {
			sidecars[base] = true
		}
	}
	orphaned := 0
	for _, f := range files {
		ext := filepath.Ext(f.Name())
		base := strings.TrimSuffix(f.Name(), ext)
		prefix, command, _ := strings.Cut(base, "-")
		_, sequenceErr := strconv.ParseUint(prefix, 10, 32)
		numbered := sequenceErr == nil && len(prefix) >= 2 && command != ""
		if !f.IsDir() && (ext == ".output" || (ext == ".txt" && numbered)) && !sidecars[base] {
			orphaned++
		}
	}
	return orphaned, nil
}

func runLedger(t *testing.T, devs []*swtele.Device) {
	t.Helper()
	l := ledger.New("corpus", time.Now(), devs)
	g := topology.Build(l)
	states := map[topology.State]int{}
	for _, k := range g.Links {
		states[k.State]++
	}
	t.Logf("devices=%d links=%v", l.Len(), states)
	x := locate.New(l, g, locate.Options{})
	conf := map[locate.Confidence]int{}
	n := 0
	for _, d := range l.Devices() {
		for _, e := range d.L3.ARP {
			if n >= 3000 {
				break
			}
			n++
			r := x.Locate(e.IP.String())
			conf[r.Confidence]++
		}
	}
	t.Logf("located=%d confidence=%v", n, conf)
}

func TestOrphanedOutputsSupportsCurrentAndLegacyNames(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"00-valid.txt", "00-valid.json", "01-new.txt", "02-legacy.output", "03-both.output", "03-both.json", "notes.txt", "device-notes.txt"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := orphanedOutputs(root); n != 2 || err != nil {
		t.Fatalf("orphan count %d: %v", n, err)
	}
}
