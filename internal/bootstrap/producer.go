package bootstrap

import (
	"context"
	"debug/buildinfo"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
	"github.com/gatework/swtele/vendors"
)

// The child tools own their device inventories, SSH protocols and command sets.
type producerResult struct {
	CollectionID string          `json:"collection_id"`
	Targets      []device.Device `json:"targets"`
	Path         string          `json:"path"`
	Receipts     []cache.Receipt `json:"receipts"`
}

type producerError string

func (e producerError) Error() string { return string(e) }

func (r *Resources) producerSources() []ObservationSource {
	if r.settings.NativeOnly {
		return nil
	}
	sources := slices.Clone(r.Config.ObservationSources)
	if r.settings.Disabled || (r.boot.Home == "" && !r.boot.Managed()) {
		return sources
	}
	for _, kind := range []overlay.Kind{overlay.Fabric, overlay.Wireless} {
		if slices.ContainsFunc(sources, func(s ObservationSource) bool { return s.Kind == kind }) {
			continue
		}
		env := r.boot
		env.App = string(kind)
		// Fabric's configured-member mode needs an intent from its own settings.
		// A wireless controller is already registered by its dedicated inventory platform.
		if path := env.Discover(); path != "" || kind == overlay.Wireless && r.Environment != nil {
			name := string(kind)
			for slices.ContainsFunc(sources, func(s ObservationSource) bool { return s.Name == name }) {
				name += "." + string(kind)
			}
			sources = append(sources, ObservationSource{Name: name, Kind: kind, Settings: path})
		}
	}
	return sources
}

func producerExecutable(src ObservationSource, search string) (string, error) {
	name := string(src.Kind)
	// A similarly named CLI can use an unrelated protocol (including the
	// Ruby wireless tool). Verify the Go command path before executing it.
	candidates := []string{src.Executable}
	if src.Executable == "" {
		if exe, err := os.Executable(); err == nil {
			bin := filepath.Dir(exe)
			candidates = []string{filepath.Join(bin, name), filepath.Join(bin, "..", "..", name, "bin", name)}
		}
		for _, dir := range filepath.SplitList(search) {
			if filepath.IsAbs(dir) {
				candidates = append(candidates, filepath.Join(dir, name))
			}
		}
	}
	for _, path := range candidates {
		if !filepath.IsAbs(path) {
			continue
		}
		info, err := buildinfo.ReadFile(path)
		fi, statErr := os.Stat(path)
		if err == nil && statErr == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 &&
			info.Main.Path == "github.com/gatework/"+name && info.Path == "github.com/gatework/"+name+"/cmd/"+name {
			return filepath.Clean(path), nil
		}
	}
	return "", producerError("producer_executable_unavailable")
}

func (r *Resources) producerSettings(args []string, src ObservationSource) ([]string, error) {
	if r.boot.Managed() && r.Environment != nil {
		child := "wireless"
		if src.Kind == overlay.Fabric {
			child = "fabric"
		}
		policy, err := r.Environment.ResolveCollection(child, 0)
		if err != nil {
			return nil, err
		}
		if r.Config.Parallel > 0 && r.Config.Parallel < policy.Parallel {
			args = append(args, "--parallel", strconv.Itoa(r.Config.Parallel))
		}
	} else if r.settings.EnvFile != "" {
		args = append(args, "--env-file", r.settings.EnvFile)
	}
	return args, nil
}

// The result envelope can contain per-device receipts. Bound diagnostics and
// discard device and authentication text; the batch records a stage reason.
func (r *Resources) runProducer(ctx context.Context, src ObservationSource, output string, hosts []string) (producerResult, error) {
	path, err := producerExecutable(src, r.boot.Environ["PATH"])
	if err != nil {
		return producerResult{}, err
	}
	args := []string{"collect", "--json", "--quiet"}
	if src.Kind == overlay.Fabric {
		args = append(args, "--configured-members")
	}
	if src.Settings != "" {
		args = append(args, "--settings", src.Settings)
	}
	// A linked standalone call must also pin its namespace in the child.
	// Otherwise the producer's own settings could select another environment.
	if r.Environment != nil || r.settings.BoundEnvironment {
		args = append(args, "--environment", r.boot.EnvironmentName(r.Environment))
	}
	args, err = r.producerSettings(args, src)
	if err != nil {
		return producerResult{}, err
	}
	if output == "" {
		args = append(args, "--dry-run")
	} else {
		if len(hosts) == 0 {
			return producerResult{}, producerError("empty_producer_selection")
		}
		args = append(args, "--output", output)
	}
	for _, h := range hosts {
		args = append(args, "--select", h)
	}
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- validated Go binary, separate arguments
	cmd.Env = []string{"HOME=" + r.boot.Home}
	for k, v := range r.boot.Environ {
		if k != "HOME" {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return producerResult{}, producerError("producer_pipe_failed")
	}
	if err := cmd.Start(); err != nil {
		return producerResult{}, producerError("producer_start_failed")
	}
	result, status, readErr := decodeProducer(stdout, src.Kind, output == "")
	_ = stdout.Close()
	exitErr := cmd.Wait()
	if err := ctx.Err(); err != nil {
		return producerResult{}, err
	}
	if readErr != nil {
		return producerResult{}, readErr
	}
	if exitErr != nil {
		if exit, ok := errors.AsType[*exec.ExitError](exitErr); ok && status == "partial" && exit.ExitCode() == term.ExitStatus(status) {
			return result, producerError("producer_partial")
		}
		return producerResult{}, producerError("producer_failed")
	}
	if status != "ok" {
		return producerResult{}, producerError("invalid_producer_result")
	}
	return result, nil
}

// Parse exactly one bounded operation. Duplicate names, another operation,
// stale envelopes and unstructured failures cannot authorize a handoff.
func decodeProducer(src io.Reader, kind overlay.Kind, preview bool) (producerResult, string, error) {
	const maxResult = 32 << 20
	reader := &io.LimitedReader{R: src, N: maxResult + 1}
	var doc struct {
		Schema    string           `json:"schema"`
		Operation string           `json:"operation"`
		Version   int              `json:"result_version"`
		Request   string           `json:"request_id"`
		Status    string           `json:"status"`
		Result    *producerResult  `json:"result"`
		Issues    []jsontext.Value `json:"issues"`
		Actions   []jsontext.Value `json:"next_actions"`
		Evidence  jsontext.Value   `json:"evidence"`
	}
	if err := json.UnmarshalRead(reader, &doc); err != nil || reader.N == 0 || doc.Schema != term.OperationSchema || doc.Operation != string(kind)+".collect" ||
		doc.Version != 1 || strings.TrimSpace(doc.Request) == "" || doc.Result == nil || doc.Issues == nil || doc.Actions == nil ||
		(doc.Evidence.Kind() != '[' && doc.Evidence.Kind() != '{') || (doc.Status != "ok" && doc.Status != "partial") {
		return producerResult{}, "", producerError("invalid_producer_result")
	}
	if preview && (doc.Status != "ok" || doc.Result.Targets == nil || doc.Result.Path != "" || doc.Result.CollectionID != "") {
		return producerResult{}, "", producerError("invalid_producer_plan")
	}
	if !preview && doc.Result.CollectionID == "" && doc.Result.Path == "" {
		return producerResult{}, "", producerError("invalid_producer_result")
	}
	return *doc.Result, doc.Status, nil
}

// fixedExport accepts one concrete batch directly under this invocation's private root.
func fixedExport(root, path string) (string, bool) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != root || filepath.Base(path) == "latest" || filepath.Base(path)[0] == '.' {
		return "", false
	}
	dir, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Clean(path) != dir {
		return "", false
	}
	fi, err := os.Lstat(dir)
	return dir, err == nil && fi.IsDir()
}

func producerReason(err error, fallback string) string {
	if reason, ok := errors.AsType[producerError](err); ok {
		return string(reason)
	}
	return fallback
}

func producerPlatform(kind overlay.Kind, d device.Device) bool {
	p := vendors.DriverPlatform(d.Platform)
	return kind == overlay.Fabric && p == "cisco_nxos" || kind == overlay.Wireless && p == "h3c_wireless"
}

func producerMembers(src ObservationSource, plan producerResult, selected map[netip.Addr]device.Device) (map[netip.Addr]device.Device, error) {
	chosen := map[netip.Addr]device.Device{}
	seen := map[netip.Addr]bool{}
	ids := map[string]bool{}
	for _, member := range plan.Targets {
		member = member.Normalize()
		if err := member.Validate(); err != nil || seen[member.Mgmt] || ids[member.ID] || !producerPlatform(src.Kind, member) {
			return nil, producerError("invalid_producer_plan")
		}
		seen[member.Mgmt] = true
		ids[member.ID] = true
		if d, ok := selected[member.Mgmt]; ok && producerPlatform(src.Kind, d) && d.Labels["view"] == member.Labels["view"] {
			chosen[member.Mgmt] = member
		}
	}
	return chosen, nil
}

func producerRoot(data string, kind overlay.Kind) (string, error) {
	if data == "" {
		return "", errors.New("producer data directory required")
	}
	if err := os.MkdirAll(data, 0700); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(data)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	for _, name := range []string{"sources", string(kind)} {
		parent = filepath.Join(parent, name)
		if err := os.Mkdir(parent, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
		st, err := os.Lstat(parent)
		if err != nil || !st.IsDir() {
			return "", errors.New("invalid producer storage directory")
		}
	}
	return os.MkdirTemp(parent, "collection-")
}

func nativeNeeds(p *platformPlan, command string) bool {
	if p == nil {
		return false
	}
	if slices.Contains(p.config, command) || slices.Contains(p.runtime, command) {
		return true
	}
	for _, probe := range p.conditional {
		before, after, instance := strings.Cut(probe.Command, "{vrf}")
		if !instance && command == probe.Command {
			return true
		}
		if instance && strings.HasPrefix(command, before) && strings.HasSuffix(command, after) &&
			vendors.ValidInstance(strings.TrimSuffix(strings.TrimPrefix(command, before), after)) {
			return true
		}
	}
	return false
}

// Cross-check the bytes delivered for each needed command against the producer's
// terminal receipt. A successful command cannot borrow a previous batch's timestamp.
func verifyProducerCommands(c capture.Capture, r *cache.Receipt, wanted func(string) bool, start, end time.Time) (map[string]cache.CommandReceipt, bool, bool) {
	proofs := map[string]cache.CommandReceipt{}
	partial := r.StorageFailure != "" || r.CloseFailure != ""
	for _, dim := range r.Dimensions {
		for _, proof := range dim.Commands {
			partial = partial || proof.Failure != "" || proof.Source == cache.SourceUnavailable
			if !wanted(proof.Command) || proof.Source == cache.SourceUnavailable {
				continue
			}
			if earlier, ok := proofs[proof.Command]; ok && earlier != proof {
				return nil, false, false
			}
			proofs[proof.Command] = proof
		}
	}
	if len(c.Outputs) != len(proofs) {
		return nil, false, false
	}
	seen := make(map[string]bool, len(c.Outputs))
	for _, o := range c.Outputs {
		proof, ok := proofs[o.Command]
		if !ok || seen[o.Command] {
			return nil, false, false
		}
		checked, ok := verifyExportedProof(o, proof, start, end)
		if !ok {
			return nil, false, false
		}
		proofs[o.Command] = checked
		seen[o.Command] = true
	}
	return proofs, partial, true
}

// Normalize the file claim only after checking that repeated receipt
// references agree. A transferable file cannot attest a live session.
func verifyExportedProof(o capture.Output, proof cache.CommandReceipt, start, end time.Time) (cache.CommandReceipt, bool) {
	if proof.Identity == cache.IdentityMatched {
		if proof.CollectionID == "" {
			return cache.CommandReceipt{}, false
		}
		proof.Identity = cache.IdentityUnavailable
	}
	if proof.Source != cache.SourceCollected && proof.Source != cache.SourceReused ||
		!matchesCollection(o, proof) || o.Failure != proof.Failure || !proof.Digest.Valid() || proof.Digest != o.Digest() || !o.RecordedAt.Equal(proof.ObservedAt) {
		return cache.CommandReceipt{}, false
	}
	if proof.ObservedAt.IsZero() {
		return proof, !o.OK()
	}
	return proof, !proof.ObservedAt.Before(start) && !proof.ObservedAt.After(end)
}

type producerInput struct {
	ref      environment.CollectionRef
	path     string
	commands map[string]cache.CommandReceipt
}

// Device workers open their own immutable capture. The fleet retains only
// receipts and paths. Unreadable or replaced command bodies fall back to native collection.
func (round *CollectionRound) deviceInputs(ctx context.Context, d device.Device) (capture.Capture, []cache.CommandReceipt, error) {
	key := cache.DeviceKey(d, d.Labels["view"])
	var raw capture.Capture
	best := map[string]cache.CommandReceipt{}
	for _, input := range round.inputs[key] {
		c, err := input.read(ctx, d, round.res.boot.EnvironmentName(round.res.Environment))
		if err != nil || c.Host != d.Mgmt || c.DeviceKey != key || ledger.CaptureConflict(c) {
			continue
		}
		c.Outputs = slices.DeleteFunc(c.Outputs, func(o capture.Output) bool {
			p := input.commands[o.Command]
			if !o.OK() || !matchesCollection(o, p) || !o.RecordedAt.Equal(p.ObservedAt) || o.Digest() != p.Digest {
				return true
			}
			if prev, ok := best[o.Command]; !ok || !prev.ObservedAt.After(p.ObservedAt) {
				best[o.Command] = p
			}
			return false
		})
		raw = raw.Merge(c)
	}
	proofs := make([]cache.CommandReceipt, 0, len(raw.Outputs))
	for _, o := range raw.Outputs {
		proofs = append(proofs, best[o.Command])
	}
	return raw, proofs, ctx.Err()
}

// Reopen and verify the immutable handoff or the complete external member
// for each worker. A file replacement after planning cannot inherit a proof.
func (input producerInput) read(ctx context.Context, d device.Device, scope string) (capture.Capture, error) {
	if input.ref.ID != "" {
		m, err := environment.LoadHandoff(ctx, input.path, input.ref, cache.DeviceKey(d, d.Labels["view"]))
		if err == nil && (!m.Receipt.BatchStored || ledger.IdentityConflict(m.Receipt)) {
			return capture.Capture{}, producerError("invalid_producer_receipt")
		}
		return m.Capture, err
	}
	resolved, err := filepath.EvalSymlinks(input.path)
	if err != nil || resolved != input.path {
		return capture.Capture{}, producerError("invalid_producer_export")
	}
	return snapshot.ReadExport(ctx, input.path, scope, d)
}
