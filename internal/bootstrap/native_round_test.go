package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

func TestFullCollectionBindsGuardedConfigAndUsesObservedFeatures(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.c.inv.all[0]
	sel, _ := device.ParseSelector(d.Mgmt.String())
	f.dial.configText = "sysname unit\nbgp 64512\nip vpn-instance blue\nipv6 route-static 2001:db8:: 32 Null0\nreturn"
	var received capture.Capture
	cr, ir, err := f.app.Collect(t.Context(), sel, nil, workflow.CollectionEvents{Observe: func(raw capture.Capture) error { received = raw; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	member, proofErr := environment.AttestedMember(cr.Receipts[0], received)
	if proofErr != nil || len(member.Capture.Outputs) < 2 {
		t.Fatalf("environment capture does not attest both guarded config and runtime: %v (%d)", proofErr, len(member.Capture.Outputs))
	}
	model := cr.View.Ledger.ByMgmt(d.Mgmt)
	b := model.Backup
	if b == nil || b.Bytes != len(f.dial.configText) || b.Digest != evidence.DigestString(f.dial.configText) || b.At.IsZero() || b.DeviceKey != cache.DeviceKey(d, "") || !model.Coverage.Complete(swtele.DimConfigBackup) || model.Config == nil || model.Config.Hostname != "unit" || !model.Config.At.Equal(b.At) {
		t.Fatalf("guarded config metadata %+v; batch %s", b, ir.Manifest.Batch)
	}
	for _, want := range []string{"display bgp peer ipv4 unicast", "display ip routing-table all-routes", "display ipv6 routing-table"} {
		o, ok := received.Output(want)
		if !slices.Contains(f.dial.asked, want) || !ok || o.CollectionID == "" || o.CollectionID == received.Outputs[0].CollectionID || o.Identity != cache.IdentityMatched {
			t.Errorf("missing feature evidence %q", want)
		}
		for _, dim := range vendors.CommandDimensions(d.Platform, want) {
			if !slices.ContainsFunc(model.Acquisition[dim].Commands, func(proof cache.CommandReceipt) bool {
				return proof.Command == want && proof.Digest == o.Digest() && matchesCollection(o, proof)
			}) {
				t.Errorf("missing ledger proof for %q in %s", want, dim)
			}
		}
	}
	raw, err := snapshot.ReadDir(t.Context(), filepath.Join(f.c.configurations, "procedures", string(b.Procedure), d.Mgmt.String()))
	if err != nil || len(raw.Outputs) != 1 || raw.DeviceKey != b.DeviceKey || raw.Outputs[0].Digest() != model.Acquisition[swtele.DimConfigBackup].Commands[0].Digest {
		t.Fatalf("wire evidence mismatch: %v", err)
	}
	archive, err := openNativeConfigArchive(f.c.configurations)
	if err != nil {
		t.Fatal(err)
	}
	if text, err := archive.text(t.Context(), *b); err != nil || text != f.dial.configText {
		t.Fatalf("read verified backup: %v", err)
	}
	wrong := *b
	wrong.Bytes++
	if text, err := archive.text(t.Context(), wrong); err == nil || text != "" {
		t.Fatal("accepted backup with incorrect byte count")
	}
	f.dial.configErr = failure.New(failure.CodeIncomplete, "truncated")
	external := t.TempDir()
	if err := os.WriteFile(filepath.Join(external, d.Mgmt.String()+".cfg"), []byte("sysname stale\nreturn"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Configs(t.Context(), external)
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := f.app.Collect(t.Context(), sel, cfg, workflow.CollectionEvents{})
	if err != nil {
		t.Fatal(err)
	}
	failed := next.View.Ledger.ByMgmt(d.Mgmt)
	if failed.Backup != nil || failed.Config != nil || failed.Coverage.Status(swtele.DimConfigBackup) != evidence.StatusFailed || !slices.Contains(next.Partial, d.Mgmt.String()) {
		t.Fatalf("old config leaked into failed current read: %+v", failed.Backup)
	}
	old, err := f.app.Open(t.Context(), ir.Manifest.Batch, false)
	if err != nil || old.Ledger.ByMgmt(d.Mgmt).Backup.Digest != b.Digest {
		t.Fatal("failure changed previous batch")
	}
}

func TestFullCollectionReusesOnlySignedCurrentCommands(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.c.inv.all[0]
	sel, _ := device.ParseSelector(d.Mgmt.String())
	start := time.Now().UTC().Add(-time.Minute)
	raw := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, d.Labels["view"])}
	at := start.Add(time.Second)
	ver := "display version"
	cfg := "display current-configuration"
	makeOutput := func(cmd, body string) capture.Output {
		return capture.Output{Command: cmd, Raw: cmd + "\n" + body + "\n<sw1>", Prompt: "<sw1>", RecordedAt: at, CollectionID: "producer", Identity: cache.IdentityUnavailable}
	}
	raw.Outputs = []capture.Output{makeOutput(ver, answers[ver]), makeOutput(cfg, "sysname shared\nreturn"), makeOutput("display cpu-usage", "corrupt")}
	var rec []cache.CommandReceipt
	for _, o := range raw.Outputs {
		rec = append(rec, cache.CommandReceipt{Command: o.Command, Source: cache.SourceCollected, ObservedAt: o.RecordedAt, Digest: o.Digest(), CollectionID: o.CollectionID, Identity: o.Identity})
	}
	rec[2].Digest = evidence.DigestString("different")
	prepared := false
	events := workflow.CollectionEvents{StartedAt: start, Prepare: func(_ context.Context, devices []device.Device) error {
		prepared = len(devices) == 1 && devices[0].Mgmt == d.Mgmt && len(f.dial.opened) == 0
		return nil
	}, RoundInputs: func(_ context.Context, _ device.Device) (capture.Capture, []cache.CommandReceipt, error) {
		return raw, rec, nil
	}}
	cr, _, err := f.app.Collect(t.Context(), sel, nil, events)
	if err != nil {
		t.Fatal(err)
	}
	got := cr.View.Ledger.ByMgmt(d.Mgmt)
	if !prepared || f.dial.configReads != 0 || len(f.dial.opened) != 1 || slices.Contains(f.dial.asked, ver) || !slices.Contains(f.dial.asked, "display cpu-usage") || got.Config == nil || got.Config.Hostname != "shared" {
		t.Fatalf("mismatched reuse plan: cfgReads=%d sessions=%d", f.dial.configReads, len(f.dial.opened))
	}
	if !cr.View.Manifest.Round().Status(got, swtele.DimConfig).Complete() || !got.CollectedAt(swtele.DimConfig).Equal(at) {
		t.Fatal("verified same-round configuration lost its original observation time")
	}
	for _, dim := range []evidence.Dimension{swtele.DimConfigBackup, swtele.DimVersion} {
		obs := got.Acquisition[dim]
		if len(obs.Commands) != 1 || obs.Commands[0].Source != cache.SourceReused || obs.Commands[0].CollectionID != "producer" || obs.Commands[0].Identity != cache.IdentityUnavailable || !obs.ObservedAt.Equal(at) {
			t.Errorf("wrong reused source or time for %s", dim)
		}
	}
	st, ok, err := f.c.snapshots.Status(t.Context(), d.Mgmt)
	if err != nil || !ok || st.Receipt == nil || st.Receipt.Source != cache.SourceCollected ||
		!st.LastAttempt.After(at) || !st.LastAttempt.Equal(cr.Receipts[0].LastAttempt) || !st.LastSuccess.Equal(st.LastAttempt) {
		t.Fatalf("mixed plan lost its live attempt: %v", err)
	}
	var reused, fresh bool
	for _, dim := range st.Receipt.Dimensions {
		for _, cmd := range dim.Commands {
			switch cmd.Command {
			case ver:
				reused = cmd.Source == cache.SourceReused && cmd.CollectionID == "producer" && cmd.ObservedAt.Equal(at) && dim.Source == cache.SourceReused
			case "display cpu-usage":
				fresh = cmd.Source == cache.SourceCollected && cmd.CollectionID != "producer" && cmd.ObservedAt.After(at)
			}
		}
	}
	if !reused || !fresh {
		t.Fatalf("mixed plan cache sources: reused=%t fresh=%t", reused, fresh)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*capture.Capture, []cache.CommandReceipt)
	}{
		{"other identity", func(c *capture.Capture, _ []cache.CommandReceipt) { c.DeviceKey = cache.DeviceKey(d, "other") }},
		{"other address", func(c *capture.Capture, _ []cache.CommandReceipt) { c.Host = netip.MustParseAddr("192.0.2.99") }},
		{"historical read", func(c *capture.Capture, rs []cache.CommandReceipt) {
			c.Outputs[0].RecordedAt = start.Add(-time.Minute)
			rs[0].ObservedAt = c.Outputs[0].RecordedAt
		}},
		{"future read", func(c *capture.Capture, rs []cache.CommandReceipt) {
			c.Outputs[0].RecordedAt = time.Now().Add(time.Hour)
			rs[0].ObservedAt = c.Outputs[0].RecordedAt
		}},
		{"changed collection", func(_ *capture.Capture, rs []cache.CommandReceipt) { rs[0].CollectionID = "foreign" }},
		{"unbound identity", func(c *capture.Capture, rs []cache.CommandReceipt) {
			c.Outputs[0].Identity = cache.IdentityMatched
			c.Outputs[0].CollectionID = ""
			rs[0].CollectionID = ""
			rs[0].Identity = cache.IdentityMatched
		}},
		{"unproven body", func(c *capture.Capture, _ []cache.CommandReceipt) { c.Outputs[0].Raw += "x" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := raw
			c.Outputs = slices.Clone(raw.Outputs)
			cmds := slices.Clone(rec)
			tc.mutate(&c, cmds)
			if _, ok := verifiedCommands(d, c, cmds, start, time.Now())[ver]; ok {
				t.Fatal("unsafe evidence reused")
			}
		})
	}
}

func TestFullPlanVendorCommands(t *testing.T) {
	t.Parallel()
	c := &collector{}
	tests := map[string][]string{
		"h3c":        {"display current-configuration"},
		"cisco_nxos": {"show running-config"},
		"cisco_ios":  {"show running-config"},
		"hillstone":  {"show configuration running"},
		"radware":    {"/cfg/dump"},
		"palo_alto":  {"set cli config-output-format set", "show config diff", "configure", "show", "exit", "show config diff"},
	}
	for platform, steps := range tests {
		p := c.Plan(device.Device{Platform: platform}, nil)
		if !slices.Equal(p.ConfigCommands, steps) || len(p.Commands) == 0 {
			t.Errorf("plan %s: %v", platform, p.ConfigCommands)
		}
	}
	text := "ipv6 unicast-routing\nvrf definition blue\nvrf definition blue\nvrf definition red;show\nvrf definition -opt\nvrf definition new vrf\nvrf definition default"
	got, err := vendors.DependentCommands(t.Context(), device.Device{Platform: "cisco_ios"}, text, capture.Capture{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"show ip route vrf blue", "show ipv6 route vrf blue"}) {
		t.Fatalf("dynamic commands %v", got)
	}
}

func TestPrepareFailureStopsNativeDial(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	errPrepare := errors.New("cancel prepare")
	_, _, err := f.app.Collect(t.Context(), device.Selector{}, nil, workflow.CollectionEvents{Prepare: func(context.Context, []device.Device) error { return errPrepare }})
	if !errors.Is(err, errPrepare) || len(f.dial.opened) != 0 {
		t.Fatalf("prepared %d sessions with error %v", len(f.dial.opened), err)
	}
}

func coveredRoundInputs(f onlineFixture, d device.Device, at time.Time, withConfig bool) workflow.CollectionEvents {
	p := f.c.Plan(d, nil)
	raw := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, "")}
	var receipts []cache.CommandReceipt
	for _, cmd := range slices.Concat(p.Commands, p.ConfigCommands) {
		body := answers[cmd]
		if cmd == p.ConfigCommands[0] {
			if !withConfig {
				continue
			}
			body = "sysname reused\nreturn"
		}
		o := capture.Output{Command: cmd, Raw: cmd + "\n" + body + "\n<sw1>", Prompt: "<sw1>", RecordedAt: at}
		raw.Outputs = append(raw.Outputs, o)
		receipts = append(receipts, cache.CommandReceipt{Command: cmd, Source: cache.SourceCollected, ObservedAt: at, Digest: o.Digest()})
	}
	return workflow.CollectionEvents{StartedAt: at.Add(-time.Second), RoundInputs: func(context.Context, device.Device) (capture.Capture, []cache.CommandReceipt, error) {
		return raw, receipts, nil
	}}
}

func TestCompletelyCoveredDeviceUsesNoSession(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Second)
	for _, tc := range []struct {
		name  string
		prior cache.Status
	}{
		{"no history", cache.Status{}},
		{"failed after success", cache.Status{LastSuccess: at.Add(-time.Hour), LastAttempt: at.Add(-time.Minute), Failure: failure.CodeAuth}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newOnlineFixture(t)
			root := t.TempDir()
			f.c.snapshots = snapshot.NewFleet(root, f.c.inv.Inventory)
			d := f.c.inv.all[0]
			sel, _ := device.ParseSelector(d.Mgmt.String())
			if !tc.prior.LastAttempt.IsZero() {
				previous := tc.prior
				previous.Receipt = &cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: previous.Failure, LastAttempt: previous.LastAttempt}
				if err := f.c.snapshots.SetStatus(t.Context(), d.Mgmt, previous); err != nil {
					t.Fatal(err)
				}
			}
			got, _, err := f.app.Collect(t.Context(), sel, nil, coveredRoundInputs(f, d, at, true))
			if err != nil || len(f.dial.opened) != 0 || got.Collected != 1 || got.Receipts[0].Source != cache.SourceReused || !got.Receipts[0].Stored {
				t.Fatalf("precollected device opened %d sessions or could not publish: %v", len(f.dial.opened), err)
			}
			scope := cachecmd.Scope{Profile: nboot.Environment{Name: "lab", CacheDir: root}, Members: f.c.inv.Inventory}
			st := runtimeStatusJSON(t, scope, d.ID)
			if st.Receipt == nil || st.Receipt.Source != cache.SourceReused || st.Receipt.Failure != "" ||
				!st.Receipt.LastAttempt.Equal(tc.prior.LastAttempt) || !got.Receipts[0].LastAttempt.Equal(tc.prior.LastAttempt) ||
				!st.LastSuccess.Equal(tc.prior.LastSuccess) || !st.LastAttempt.Equal(tc.prior.LastAttempt) || st.Failure != tc.prior.Failure {
				t.Fatalf("reusing evidence changed the device attempt: %+v", st)
			}
			count := 0
			for _, dim := range st.Receipt.Dimensions {
				for _, cmd := range dim.Commands {
					count++
					if cmd.Source != cache.SourceReused || !cmd.ObservedAt.Equal(at) {
						t.Fatal("reused command lost its source or observation time")
					}
				}
			}
			if count == 0 {
				t.Fatal("missing runtime evidence")
			}
		})
	}
}

func runtimeStatusJSON(t *testing.T, scope cachecmd.Scope, id string) cache.Status {
	t.Helper()
	cmd := &cobra.Command{Use: "status"}
	cmd.Flags().Bool("json", true, "")
	cmd.SetContext(t.Context())
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := scope.Status(cmd); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Result struct {
			Devices []struct {
				Device  string
				Attempt *cache.Status
			}
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, row := range doc.Result.Devices {
		if row.Device == id && row.Attempt != nil {
			return *row.Attempt
		}
	}
	t.Fatal("missing device status")
	return cache.Status{}
}

func TestLiveConfigurationStillCountsAsAnAttempt(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.c.inv.all[0]
	sel, _ := device.ParseSelector(d.Mgmt.String())
	at := time.Now().UTC().Add(-time.Second)
	got, _, err := f.app.Collect(t.Context(), sel, nil, coveredRoundInputs(f, d, at, false))
	if err != nil || len(f.dial.opened) != 1 || f.dial.configReads != 1 || len(f.dial.asked) != 0 || got.Receipts[0].Source != cache.SourceCollected {
		t.Fatalf("expected only a live configuration read: %v", err)
	}
	st, ok, err := f.c.snapshots.Status(t.Context(), d.Mgmt)
	if err != nil || !ok || st.Receipt == nil || !st.LastAttempt.After(at) || !st.LastSuccess.Equal(st.LastAttempt) {
		t.Fatalf("configuration-only attempt not recorded: %v", err)
	}
	for _, dim := range st.Receipt.Dimensions {
		if len(dim.Commands) > 0 && dim.Source != cache.SourceReused {
			t.Fatal("configuration read relabelled a runtime command")
		}
	}
}

func TestInactiveBGPDoesNotLowerNativeIdentity(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.c.inv.all[0]
	sel, _ := device.ParseSelector(d.Mgmt.String())
	f.app.Decoder = completeFixtureDecoder{decoder{loc: time.UTC}}
	got, _, err := f.app.Collect(t.Context(), sel, nil, workflow.CollectionEvents{})
	if err != nil {
		t.Fatal(err)
	}
	rc := got.Receipts[0]
	var inactiveBGP, matched bool
	for _, dim := range rc.Dimensions {
		if dim.Dimension == swtele.DimBGP {
			inactiveBGP = len(dim.Commands) == 0 && dim.Status == evidence.StatusNotRequested
		}
		for _, cmd := range dim.Commands {
			if cmd.Identity != cache.IdentityMatched {
				t.Fatal("fixture returned an unverified command")
			}
			matched = true
		}
	}
	if !inactiveBGP || !matched || rc.Identity != cache.IdentityMatched || rc.Failure != "" {
		t.Fatalf("inactive BGP lowered verified identity: inactive=%t identity=%s failure=%s", inactiveBGP, rc.Identity, rc.Failure)
	}
}

func TestRejectedOrSupersededReceiptIsRecollected(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "sw", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "nxos"}
	at := time.Now().UTC().Add(-time.Second)
	known := capture.Output{Command: "show running-config", Raw: "hostname sw", RecordedAt: at}
	rec := cache.CommandReceipt{Command: known.Command, Digest: known.Digest(), ObservedAt: at, Source: cache.SourceCollected}
	c := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, ""), Outputs: []capture.Output{known}}
	check := func(c capture.Capture, receipts []cache.CommandReceipt) {
		t.Helper()
		if len(verifiedCommands(d, c, receipts, at.Add(-time.Second), time.Now())) != 0 {
			t.Fatal("unverified response entered the read plan")
		}
	}
	duplicate := known
	duplicate.Failure = failure.CodeRejected
	c.Outputs = append(c.Outputs, duplicate)
	check(c, []cache.CommandReceipt{rec})
	c.Outputs = c.Outputs[:1]
	bad := rec
	bad.Failure = failure.CodeIncomplete
	check(c, []cache.CommandReceipt{rec, bad})
	c.Outputs[0].Raw = "show running-config\r\n% Invalid input detected at '^' marker.\nunit#"
	rec.Digest = c.Outputs[0].Digest()
	check(c, []cache.CommandReceipt{rec})
}

func TestNativeTransportTimeoutContinuesOnOneNewSession(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.c.inv.all[0]
	sel, _ := device.ParseSelector(d.Mgmt.String())
	f.dial.stopAt = "display link-aggregation verbose"
	var observed capture.Capture
	cr, _, err := f.app.Collect(t.Context(), sel, nil, workflow.CollectionEvents{Observe: func(raw capture.Capture) error { observed = raw; return nil }})
	if err != nil || len(f.dial.opened) != 2 || f.dial.configReads != 1 || !slices.Equal(f.dial.asked, f.c.Plan(d, nil).Commands) {
		t.Fatalf("interrupted read: sessions=%d backup=%d remaining=%d err=%v", len(f.dial.opened), f.dial.configReads, len(f.dial.asked), err)
	}
	if !slices.Contains(cr.Partial, d.Mgmt.String()) || cr.Receipts[0].Failure != failure.CodeTimeout {
		t.Fatal("lost first terminal failure")
	}
	first, ok := observed.Output(f.dial.stopAt)
	last := observed.Outputs[len(observed.Outputs)-1]
	if !ok || first.CollectionID == "" || first.CollectionID == last.CollectionID || last.CollectionID == "" {
		t.Fatal("continuation lost physical exchange identity")
	}
	radware := f.c.Plan(device.Device{Platform: "radware"}, nil)
	if radware.Commands[len(radware.Commands)-1] != "/info/l3/ip" {
		t.Fatal("slow Alteon address read precedes independent telemetry")
	}
}

func TestWirelessModelExclusionsRespectExactInventoryModel(t *testing.T) {
	t.Parallel()
	for _, extra := range []bool{false, true} {
		unknown := nativeMemberProfile(device.Device{Platform: "h3c_wireless"}, extra)
		if unknown == nil || slices.Contains(unknown.runtime, "display ospf peer") || slices.Contains(unknown.runtime, "display irf") {
			t.Errorf("extra=%v: unknown model must defer model-dependent commands", extra)
		}
	}
	c := collector{}
	for model, missing := range map[string]string{"H3C WX5540H": "display ospf peer", "WX5540X": "display ospf peer", "H3C WX2580X Access Controller": "display irf"} {
		p := c.Plan(device.Device{Platform: "h3c_wireless", Model: model}, nil)
		if slices.Contains(p.Commands, missing) || slices.Contains(p.Conditional, missing) {
			t.Errorf("%s scheduled rejected command %q", model, missing)
		}
	}
	for _, model := range []string{"WX5540HA", "WX3508H"} {
		if !slices.Contains(c.Plan(device.Device{Platform: "h3c_wireless", Model: model}, nil).Commands, "display ospf peer") {
			t.Errorf("%s incorrectly excluded", model)
		}
	}
}

func TestConfigReuseRejectsDeviceErrorInSuccessfulReceipt(t *testing.T) {
	t.Parallel()
	p := nativeProfile("cisco_nxos", false)
	const cmd = "show running-config"
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{"hostname sw", true},
		{"hostname sw\n% Invalid command at '^' marker", false},
	} {
		s := nativeSession{state: &nativeDevice{profile: p}, available: map[string]capture.Output{cmd: {Command: cmd, Raw: tc.raw, RecordedAt: time.Now()}}}
		s.prepareConfig(t.Context())
		if (s.configText != "") != tc.valid || s.configRaw.Empty() == tc.valid {
			t.Errorf("unexpected config reuse for %q", tc.raw)
		}
	}
}

func TestConfigProcedureRetainsEveryGuardAndOldestTime(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	d := device.Device{ID: "fw", Mgmt: netip.MustParseAddr("192.0.2.8"), Platform: "palo_alto"}
	state := &nativeDevice{profile: &platformPlan{config: []string{"guard", "read", "guard"}}}
	raw := capture.Capture{DeviceKey: cache.DeviceKey(d, ""), Host: d.Mgmt}
	for i, cmd := range state.profile.config {
		raw.Outputs = append(raw.Outputs, capture.Output{Command: cmd, Raw: "verified", CollectionID: "one-exchange", Identity: cache.IdentityMatched, RecordedAt: at.Add(time.Duration(i) * time.Second)})
	}
	a, err := openNativeConfigArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.save(t.Context(), state, "config", raw, nil, cache.SourceCollected); err != nil {
		t.Fatal(err)
	}
	dim := state.configReceipt()
	if !dim.ObservedAt.Equal(at) || !state.backup.Backup.At.Equal(at.Add(2*time.Second)) || len(dim.Commands) != 3 || dim.Identity != cache.IdentityMatched {
		t.Fatalf("multi-step configuration summary: %+v", dim)
	}
	rc := cache.Receipt{Device: d, Source: cache.SourceCollected, Identity: dim.Identity, Dimensions: []cache.DimensionReceipt{dim}}
	if _, err := environment.AttestedMember(rc, raw); err != nil {
		t.Fatal(err)
	}
	digest := procedureDigest(raw)
	raw.Outputs[2].CollectionID = "different"
	if procedureDigest(raw) == digest {
		t.Fatal("procedure ignored a substituted guard")
	}
	if _, err := environment.AttestedMember(rc, raw); err == nil {
		t.Fatal("accepted mismatched guard proof")
	}
}

func TestFullCollectionAssessesConfigAfterReopen(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	d := f.c.inv.all[0]
	sel, err := device.ParseSelector(d.Mgmt.String())
	if err != nil {
		t.Fatal(err)
	}
	f.dial.configText = "sysname unit\n#\ninterface GigabitEthernet1/0/1\n shutdown\n#\nreturn"
	f.dial.own = map[string]string{
		"display interface":                   "GigabitEthernet1/0/1\nCurrent state: UP\n",
		"display interface brief down":        "Interface            Link Cause\n",
		"display interface brief description": answers["display interface brief"],
	}
	cr, ir, err := f.app.Collect(ctx, sel, nil, workflow.CollectionEvents{})
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := f.app.Open(ctx, ir.Manifest.Batch, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []*workflow.View{cr.View, reopened} {
		model := v.Ledger.ByMgmt(d.Mgmt)
		round := v.Manifest.Round()
		if !ledger.ObservedConfig(model) || model.Config.Source != ledger.ConfigSourceNative || !round.Status(model, swtele.DimConfig).Complete() {
			t.Fatal("verified configuration lost when projecting command receipts")
		}
		c := round.Coverage(model)
		if !c.Complete(swtele.DimConfig, swtele.DimInterfaces) {
			t.Fatalf("missing inputs: config=%s interfaces=%s", c.Status(swtele.DimConfig), c.Status(swtele.DimInterfaces))
		}
		observed := v.Intent(model, "GE1/0/1", nil)
		if observed.Status != "observed" || observed.Current.Values == nil || observed.Current.Values.Admin != swtele.StateDown || !observed.Current.ObservedAt.Equal(model.Backup.At) {
			t.Fatalf("missing published intent %+v", observed)
		}
		drift := v.Drift(model, "GE1/0/1")
		if drift.Status != "drifted" || !slices.ContainsFunc(drift.Fields, func(p swtele.PortComparison) bool { return p.Field == "admin" && p.State == swtele.ComparisonDrift }) {
			t.Fatalf("drift not comparable: %+v", drift)
		}
		risks, err := v.Assess(ctx, assess.Policy{}, func(dev *swtele.Device) bool { return dev.SameObservation(d) })
		if err != nil || len(risks) != 1 {
			t.Fatalf("assessment: %d, %v", len(risks), err)
		}
		if !slices.ContainsFunc(risks[0].Assessment.Findings, func(f assess.Finding) bool { return f.Rule == "config.admin_state" }) {
			t.Fatal("missing drift between runtime up and configured shutdown")
		}
	}
	parent := reopened.Ledger.ByMgmt(d.Mgmt)
	_, refreshed, err := f.app.Refresh(ctx, reopened, workflow.RefreshRequest{Devices: []*swtele.Device{parent}, Dims: []evidence.Dimension{swtele.DimCPU}})
	if err != nil {
		t.Fatal(err)
	}
	child := refreshed.Ledger.ByMgmt(d.Mgmt)
	if child.Config == nil || !child.Config.At.Equal(parent.Config.At) || refreshed.Manifest.Round().Status(child, swtele.DimConfig) != evidence.StatusNotRequested {
		t.Fatal("inherited configuration must retain provenance without entering a CPU sample")
	}
}

func TestNativeCollectionSkipsExternalConfigurationDirectory(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	r := Resources{App: f.app, ConfigsDir: filepath.Join(t.TempDir(), "missing")}
	for _, override := range []string{"", filepath.Join(t.TempDir(), "other")} {
		if r.CollectionConfigDir(override) != "" {
			t.Fatal("unexpected external configuration directory lookup")
		}
	}
}

func TestNativeBackupAndPartialIntentRemainIndependent(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	f.dial.configText = "sysname unit\n#\ninterface GigabitEthernet1/0/1\n port link-type trunk\n port trunk permit vlan 10 bad\n#\nreturn"
	cr, _ := collectKind(t, f, "running-config")
	d := cr.View.Ledger.ByMgmt(f.c.inv.all[0].Mgmt)
	round := cr.View.Manifest.Round()
	if cr.BackedUp != 1 || !round.Status(d, swtele.DimConfigBackup).Complete() ||
		round.Status(d, swtele.DimConfig) != evidence.StatusPartial || !slices.Contains(cr.Partial, d.Identity.Mgmt.String()) {
		t.Fatal("a complete guarded read must not hide an incomplete intent decode")
	}
}
