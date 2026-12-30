package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func situationInstallation(t *testing.T) (nboot.Env, *bootstrap.Resources) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "gatework")
	env := nboot.Env{App: "swtele", Home: t.TempDir(), Environ: map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}}
	config := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(root, "gatework.yml"):      fmt.Sprintf("layout_version: %d\n", nboot.LayoutVersion),
		filepath.Join(config, "environment.yml"): "freshness: {runtime: 30m}\ncollect:\n  modules:\n    swtele:\n      schedule: {enabled: true, all: true}\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := bootstrap.LoadSettings(t.Context(), env, bootstrap.Settings{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	return env, r
}

func situationEvidence(t *testing.T, d *swtele.Device, at time.Time) (cache.Receipt, environment.Member) {
	t.Helper()
	raw := capture.Capture{Host: d.Identity.Mgmt}
	rc := cache.Receipt{Device: d.Identity, Source: cache.SourceCollected, Stored: true}
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters} {
		o := capture.Output{Command: "show " + string(dim), Raw: "private-synthetic-output", RecordedAt: at}
		raw.Outputs = append(raw.Outputs, o)
		cmd := cache.CommandReceipt{Command: o.Command, ObservedAt: at, Source: rc.Source, Digest: o.Digest()}
		rc.Dimensions = append(rc.Dimensions, cache.DimensionReceipt{Dimension: dim, Status: evidence.StatusComplete, Source: rc.Source, ObservedAt: at, Commands: []cache.CommandReceipt{cmd}})
	}
	member, err := environment.AttestedMember(rc, raw)
	if err != nil {
		t.Fatal(err)
	}
	return rc, member
}

func publishSituationRounds(t *testing.T, env nboot.Env, r *bootstrap.Resources, now time.Time) []string {
	t.Helper()
	ctx := t.Context()
	dbPath, err := environment.Path(env.DatabaseTarget("lab"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	db, err := environment.OpenWriter(ctx, dbPath, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	env.App = "netops"
	dir := env.Paths("lab").Jobs()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	scope := patrol.ScheduleScope("lab", "swtele", r.Environment.Collect.Modules["swtele"].Schedule)
	var ids []string
	var previous string
	for i, crc := range []uint64{0, 0, 100, 900} {
		at := now.Add(time.Duration(i-4) * time.Minute)
		c := environment.NewCollection("swtele", at.Add(-time.Second))
		c.Finished = at.Add(time.Second)
		m := ledger.Manifest{At: at, Previous: previous, AssessPolicy: json.RawMessage("{}"), CollectionID: c.ID}
		devices := []*swtele.Device{counterSwitch(at, crc), counterSwitch(at, 0)}
		devices[1].Identity.Mgmt = netip.MustParseAddr("192.0.2.2")
		if i == 3 {
			// A scoped one-device publication follows three full scheduled runs.
			devices = devices[:1]
			m.SourceHosts = []string{devices[0].Identity.Mgmt.String()}
		}
		for j, d := range devices {
			d.Identity.ID, d.Identity.Name = fmt.Sprintf("switch-%d", j), fmt.Sprintf("private-edge-%d", j)
			d.Identity.Platform, d.Identity.Site = "nxos", "dc1"
			rc, member := situationEvidence(t, d, at)
			m.Receipts = append(m.Receipts, rc)
			c.Devices = append(c.Devices, member)
		}
		if err := db.Save(ctx, c); err != nil {
			t.Fatal(err)
		}
		published, err := r.App.Ledgers.Publish(ctx, previous, m, devices, nil)
		if err != nil {
			t.Fatal(err)
		}
		previous = published.Batch
		ids = append(ids, previous)
		if m.SourceHosts != nil {
			continue
		}
		round := patrol.Round{Environment: "lab", Job: "swtele.runtime", Scope: string(scope), State: "completed", At: c.Started, Finished: c.Finished, Collection: c.ID, Ledger: previous}
		if err := round.Confirm(ctx, dbPath); err != nil || round.State != "completed" || round.Members != 2 {
			t.Fatalf("invalid regular receipt %+v, %v", round, err)
		}
		if err := patrol.Record(ctx, dir, round); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

func TestSituationScheduled(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	env, r := situationInstallation(t)
	now := time.Now().UTC().Truncate(time.Second)
	ids := publishSituationRounds(t, env, r, now)
	if result, err := r.BackfillHistory(ctx); err != nil || result.Indexed != len(ids) {
		t.Fatalf("backfill %+v, %v", result, err)
	}
	got, err := r.Situation(ctx, "", "", now)
	if err != nil || len(got.Selection.Gaps) > 0 || !got.Selection.Query.Scheduled || got.Before.ID != ids[1] || got.After.ID != ids[2] ||
		len(got.History) != 3 || got.History[2].Ledger.Batch != ids[0] || len(got.Recent) != 1 || got.Recent[0].Ledger.Batch != ids[3] {
		t.Fatalf("selection %+v, %v", got.Selection, err)
	}

	// LLDP was deliberately omitted: the result must remain usable and
	// explicitly partial, even though the counter evidence is comparable.
	run := func() workflow.SituationReport {
		t.Helper()
		var stdout, stderr bytes.Buffer
		runEnv := Env{Home: env.Home, Environ: env.Environ, Now: func() time.Time { return now }, Stdout: &stdout, Stderr: &stderr}
		code := Run(ctx, []string{"situation", "--json"}, runEnv)
		var doc struct {
			Operation string
			Status    string
			Result    workflow.SituationReport
		}
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || doc.Operation != "swtele.situation" || doc.Status != "partial" || code != ExitError {
			t.Fatalf("situation exit %d, %v, %s / %s", code, err, &stdout, &stderr)
		}
		for _, private := range []string{"192.0.2.", "private-edge-", "switch-0", "private-synthetic-output"} {
			if bytes.Contains(stdout.Bytes(), []byte(private)) {
				t.Errorf("situation disclosed %q", private)
			}
		}
		return doc.Result
	}
	report := run()
	if report.Source != "runtime" || report.Batch != ids[2] || report.Compare != ids[1] || !report.Comparable || report.Summary.Targets != 2 ||
		!slices.Equal(report.TrendBatches, []string{ids[2], ids[1], ids[0]}) || len(report.Recent) != 1 {
		t.Fatalf("local publication displaced scheduled evidence %+v", report)
	}
	if recent := report.Recent[0]; recent.Batch != ids[3] || recent.Kind != "scoped" || recent.Targets != 1 || recent.FreshDevices != 1 {
		t.Fatalf("unexpected later observation %+v", recent)
	}
	if report.Summary.New != 1 || report.Summary.Blind != 2 || len(report.Sites) != 1 || report.Sites[0].BlindSpots["neighbors.not_requested"] != 2 {
		t.Fatalf("lost counter finding or neighbor blind spots %+v", report)
	}

	// An interrupted subsequent patrol blocks the trend but leaves the last
	// verified pair and the newer scoped evidence available.
	env.App = "netops"
	latest := got.Selection.Query.AfterRound
	failed := patrol.Round{Environment: "lab", Job: latest.Job, Scope: latest.Scope, At: now.Add(-30 * time.Second), State: "failed"}
	if err := patrol.Record(ctx, env.Paths("lab").Jobs(), failed); err != nil {
		t.Fatal(err)
	}
	interrupted := run()
	if !slices.Contains(interrupted.Gaps, "last_round_incomplete") || len(interrupted.TrendBatches) != 0 || !interrupted.Comparable ||
		interrupted.Batch != ids[2] || interrupted.Compare != ids[1] || len(interrupted.Recent) != 1 || interrupted.Recent[0].Batch != ids[3] {
		t.Fatalf("failed receipt changed evidence or retained trend %+v", interrupted)
	}
}
