package store

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	nstore "github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestFailedSecondInputPreservesPublishedBatch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := OpenContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1000, 0)
	var devs []*swtele.Device
	var inputs []capture.Capture
	m := ledger.Manifest{At: at, Inputs: map[string]evidence.Digest{}}
	for _, addr := range []string{"192.0.2.1", "192.0.2.2"} {
		h := netip.MustParseAddr(addr)
		o := capture.Output{Command: "show clock", Raw: "first generation", RecordedAt: at}
		inputs = append(inputs, capture.Capture{Host: h, Outputs: []capture.Output{o}})
		devs = append(devs, swtele.New(device.Device{Mgmt: h}, at))
		m.Inputs[addr] = o.Digest()
	}
	ctx := t.Context()
	parent, err := s.Publish(ctx, "", m, devs, inputs)
	if err != nil {
		t.Fatal(err)
	}
	for i := range inputs {
		inputs[i].Outputs[0].Raw = "second generation"
	}
	// The second sidecar cannot represent this timestamp. The first host
	// was already written by a publisher that saves hosts one at a time.
	inputs[1].Outputs[0].RecordedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	m.Receipts = []cache.Receipt{{Source: cache.SourceCollected, Device: devs[0].Identity}}
	m.Parent = parent.Batch
	m.At = at.Add(time.Minute)
	if _, err := s.Publish(ctx, parent.Batch, m, devs, inputs); err == nil {
		t.Fatal("unrepresentable second input published")
	}
	if m.Receipts[0].Stored {
		t.Fatal("failed input marked as stored")
	}
	assertParent := func() {
		t.Helper()
		latest, err := s.Latest(ctx)
		if err != nil || latest != parent.Batch {
			t.Fatalf("latest=%q err=%v", latest, err)
		}
		raw, err := snapshot.Open(filepath.Join(dir, "raw"))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range devs {
			h := d.Identity.Mgmt
			c, ok, err := raw.Load(ctx, h)
			if err != nil || !ok || len(c.Outputs) != 1 || c.Outputs[0].Digest() != parent.Inputs[h.String()] {
				t.Errorf("published device %s lost its verified source", h)
			}
		}
	}
	assertParent()
	// Hold the second device's public lock, then cancel once the first
	// new directory is live. This exercises rollback after activation.
	inputs[1].Outputs[0].RecordedAt = at
	cache, err := snapshot.Open(filepath.Join(dir, "raw"))
	if err != nil {
		t.Fatal(err)
	}
	lock, err := cache.Lock(ctx, inputs[1].Host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	stopping, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := s.Publish(stopping, parent.Batch, m, devs, inputs); done <- err }()
	promoted := filepath.Join(cache.Root(), inputs[0].Host.String(), "01-show-clock.txt")
	for {
		data, _ := os.ReadFile(promoted)
		if string(data) == "second generation" {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("publication stopped before the first host switched: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted publication: %v", err)
	}
	assertParent()
}

// Reopen at the boundary between a complete manifest and the LATEST write.
// The first host starts with only its native backup, the second is new.
func TestInterruptedInputPublication(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"before latest", "after latest"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			ctx, root := t.Context(), t.TempDir()
			s, err := OpenContext(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			at := time.Unix(2000, 0)
			h1, h2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
			one := swtele.New(device.Device{Mgmt: h1}, at)
			two := swtele.New(device.Device{Mgmt: h2}, at)
			answer := func(h netip.Addr, text string) capture.Capture {
				return capture.Capture{Host: h, Prompt: "<fixture>", Outputs: []capture.Output{{Command: "show clock", Prompt: "<fixture>", Raw: text, RecordedAt: at, RecordedPrompts: &capture.Prompts{Before: "<fixture>", After: "\x00<fixture>"}}}}
			}
			parent, err := s.Publish(ctx, "", ledger.Manifest{At: at}, []*swtele.Device{one}, []capture.Capture{answer(h1, "previous")})
			if err != nil {
				t.Fatal(err)
			}
			oldDir := filepath.Join(root, "raw", h1.String())
			sidecar := filepath.Join(oldDir, "01-show-clock.json")
			original, err := os.ReadFile(sidecar)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(oldDir, oldDir+".old"); err != nil {
				t.Fatal(err)
			}
			if err := s.preparePublication(); err != nil {
				t.Fatal(err)
			}
			b, err := nstore.NewBatch(filepath.Join(root, "ledger"), at.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			child := ledger.Manifest{Batch: filepath.Base(b.Root()), At: at.Add(time.Minute), Parent: parent.Batch, Schema: swtele.Schema}
			inputs := []capture.Capture{answer(h1, "changed"), answer(h2, "created")}
			child.Inputs = map[string]evidence.Digest{}
			for _, c := range inputs {
				digest, err := ledger.InputDigest(c)
				if err != nil {
					t.Fatal(err)
				}
				child.Inputs[c.Host.String()] = digest
			}
			if err := s.writeBatch(ctx, b, &child, parent, []*swtele.Device{one, two}, inputs); err != nil {
				t.Fatal(err)
			}
			committed := state == "after latest"
			if committed {
				if _, err := s.root.Write(ctx, "ledger/LATEST", []byte(child.Batch+"\n")); err != nil {
					t.Fatal(err)
				}
			}
			all, err := s.Batches()
			if err != nil || slices.Contains(all, child.Batch) != committed {
				t.Fatalf("batch visibility before recovery: %v %v", all, err)
			}
			reopened, err := OpenContext(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := snapshot.Open(filepath.Join(root, "raw"))
			if err != nil {
				t.Fatal(err)
			}
			latest, err := reopened.Latest(ctx)
			if err != nil {
				t.Fatal(err)
			}
			first, ok, err := raw.Load(ctx, h1)
			if err != nil || !ok || len(first.Outputs) != 1 {
				t.Fatalf("first input: present=%t error=%v", ok, err)
			}
			second, gotSecond, err := raw.Load(ctx, h2)
			if err != nil {
				t.Fatal(err)
			}
			if committed {
				if latest != child.Batch || first.Outputs[0].Raw != "changed" || !gotSecond || second.Outputs[0].Raw != "created" {
					t.Fatal("committed inputs lost")
				}
			} else {
				restored, err := os.ReadFile(sidecar)
				if err != nil || !bytes.Equal(original, restored) || latest != parent.Batch || first.Outputs[0].Raw != "previous" || gotSecond {
					t.Fatal("previous generation not restored verbatim")
				}
			}
			if _, err := os.Stat(s.inputDir()); !os.IsNotExist(err) {
				t.Errorf("transaction remains: %v", err)
			}
		})
	}
}

func TestOfflinePublicationRecoversAtLatest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ batches, latest string }{{"ledger", "ledger/LATEST"}, {"batches", "latest"}} {
		t.Run(tc.batches, func(t *testing.T) {
			t.Parallel()
			checkOfflineRecovery(t, tc.batches, tc.latest)
		})
	}
}

func checkOfflineRecovery(t *testing.T, batches, latestPath string) {
	t.Helper()
	for _, committed := range []bool{false, true} {
		ctx, root := t.Context(), t.TempDir()
		layout := CollectionLayout{Root: root}
		if batches == "batches" {
			layout.Batches = filepath.Join(root, batches)
		}
		s, err := layout.Open(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		at := time.Unix(3000, 0)
		dev := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
		ds := []*swtele.Device{dev}
		parent, err := s.Save(ctx, at, "source", ds, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.preparePublication(); err != nil {
			t.Fatal(err)
		}
		b, err := nstore.NewBatch(filepath.Join(root, batches), at.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		m := ledger.Manifest{At: at.Add(time.Minute), Batch: filepath.Base(b.Root()), Schema: swtele.Schema}
		if err := s.writeBatch(ctx, b, &m, ledger.Manifest{}, ds, nil); err != nil {
			t.Fatal(err)
		}
		want := parent.Batch
		if committed {
			want = m.Batch
			if _, err := s.root.Write(ctx, latestPath, []byte(want)); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			reopened, err := layout.Open(ctx, false)
			if err != nil {
				t.Fatal(err)
			}
			latest, err := reopened.Latest(ctx)
			if err != nil || latest != want {
				t.Fatalf("latest %s: %v", latest, err)
			}
			batches, err := reopened.Batches()
			if err != nil || slices.Contains(batches, m.Batch) != committed {
				t.Fatalf("batches %v: %v", batches, err)
			}
			_, _, err = reopened.Load(ctx, m.Batch)
			if committed && err != nil || !committed && !errors.Is(err, ErrNoBatch) {
				t.Fatalf("named batch: %v", err)
			}
		}
	}
}

func TestRecoveryPreservesBatchesWithInconsistentCommitRecord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, pointer string
		staleMarker   bool
		missing       bool
	}{
		{name: "empty pointer"},
		{name: "missing pointer", missing: true},
		{name: "invalid calendar date", pointer: "2026-02-30_01-02-03"},
		{name: "dangling pointer", pointer: "2025-01-01_01-02-03"},
		{name: "journal predates latest", staleMarker: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, root := t.Context(), t.TempDir()
			s, err := OpenContext(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
			first, err := s.Save(ctx, at, "first", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			last, err := s.Save(ctx, at.Add(time.Minute), "last", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.preparePublication(); err != nil {
				t.Fatal(err)
			}
			marker := last.Batch
			if tc.staleMarker {
				marker = first.Batch
			} else if tc.missing {
				if err := s.root.Remove("ledger/LATEST"); err != nil {
					t.Fatal(err)
				}
			} else if _, err := s.root.Write(ctx, "ledger/LATEST", []byte(tc.pointer)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.root.Write(ctx, "raw/"+pendingInputs+"/batch", []byte(marker)); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenContext(ctx, root); err == nil {
				t.Error("recovery treated an inconsistent commit record as a rollback")
			}
			for _, batch := range []string{first.Batch, last.Batch} {
				if _, err := os.Stat(filepath.Join(root, "ledger", batch, "manifest.json")); err != nil {
					t.Errorf("recovery lost published batch %s: %v", batch, err)
				}
			}
			if _, err := os.Stat(filepath.Join(s.inputDir(), "batch")); err != nil {
				t.Errorf("recovery discarded journal: %v", err)
			}
		})
	}
}

// An abrupt exit while large device files are still being prepared must not
// leave an unlisted ledger directory behind or advance the metrics window.
func TestRecoveryBeforeManifest(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	s, err := OpenContext(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1000, 0)
	parent, err := s.Save(ctx, at, "source", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.preparePublication(); err != nil {
		t.Fatal(err)
	}
	b, err := nstore.NewBatch(filepath.Join(root, "ledger"), at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(b.Root())
	if _, err := s.root.Write(ctx, "raw/"+pendingInputs+"/batch", []byte(name)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write(ctx, "devices/192.0.2.1.json", []byte("partial")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := s.MetricsWindow(ctx, "", 2, nil)
		if err != nil || len(got) != 1 || got[0].Batch != parent.Batch {
			t.Fatalf("metrics: %v %v", got, err)
		}
		if _, err := os.Stat(b.Root()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("uncommitted directory: %v", err)
		}
	}
	if err := s.preparePublication(); err != nil {
		t.Fatal(err)
	}
	empty, err := nstore.NewBatch(filepath.Join(root, "ledger"), at.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenContext(ctx, root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(empty.Root()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty allocation survived: %v", err)
	}
}

func interruptedInputBatch(t *testing.T) (*Store, ledger.Manifest, *nstore.Store, ledger.Manifest) {
	t.Helper()
	ctx, root := t.Context(), t.TempDir()
	s, err := OpenContext(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	raw := stageCapture()
	at := raw.Outputs[0].RecordedAt
	parent, err := s.Publish(ctx, "", ledger.Manifest{At: at}, nil, []capture.Capture{raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.preparePublication(); err != nil {
		t.Fatal(err)
	}
	b, err := nstore.NewBatch(filepath.Join(root, "ledger"), at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	next := ledger.Manifest{Batch: filepath.Base(b.Root()), At: at.Add(time.Minute), Schema: swtele.Schema}
	raw.Outputs[0].Raw = "next"
	digest, err := ledger.InputDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	next.Inputs = map[string]evidence.Digest{raw.Host.String(): digest}
	if err := s.writeBatch(ctx, b, &next, ledger.Manifest{}, nil, []capture.Capture{raw}); err != nil {
		t.Fatal(err)
	}
	return s, parent, b, next
}

func TestRecoveryPreservesPreviousInputsWhenJournalIsIncomplete(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		manifest    bool
		conflicting bool
	}{
		{name: "marker lost before manifest"},
		{name: "marker lost after manifest", manifest: true},
		{name: "conflicting old and absent", conflicting: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, parent, b, next := interruptedInputBatch(t)
			ctx, root := t.Context(), s.Root()
			if !tc.manifest {
				if err := b.Remove("manifest.json"); err != nil {
					t.Fatal(err)
				}
			}
			marker := filepath.Join(s.inputDir(), "batch")
			absent := filepath.Join(s.inputDir(), "absent", stageCapture().Host.String())
			if tc.conflicting {
				if err := os.WriteFile(absent, nil, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(marker); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenContext(ctx, root); err == nil {
				t.Error("recovered ambiguous input state")
			}
			assertStagedCapture(t, filepath.Join(s.inputDir(), "old"))
			// Once the missing evidence is restored, the same journal can roll back.
			if tc.conflicting {
				if err := os.Remove(absent); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(marker, []byte(next.Batch), 0600); err != nil {
				t.Fatal(err)
			}
			reopened, err := OpenContext(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			if latest, err := reopened.Latest(ctx); err != nil || latest != parent.Batch {
				t.Fatalf("latest after recovery: %q, %v", latest, err)
			}
			assertStagedCapture(t, filepath.Join(root, "raw"))
			if _, err := os.Stat(b.Root()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unpublished files survived rollback: %v", err)
			}
		})
	}
}

func TestRollbackRequiresReadableBackup(t *testing.T) {
	t.Parallel()
	s, _, _, _ := interruptedInputBatch(t)
	host := stageCapture().Host.String()
	if err := os.WriteFile(filepath.Join(s.inputDir(), "old", host, "01-show-clock.txt"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenContext(t.Context(), s.Root()); err == nil {
		t.Fatal("installed corrupt previous generation")
	}
	if data, err := os.ReadFile(filepath.Join(s.Root(), "raw", host, "01-show-clock.txt")); err != nil || string(data) != "next" {
		t.Fatalf("live capture removed during preflight: %v", err)
	}
}

func TestRecoveryRetainsBackupUntilCommittedGenerationIsReadable(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"truncated manifest", "missing capture", "truncated capture", "wrong generation", "missing proof"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, _, b, next := interruptedInputBatch(t)
			if _, err := s.root.Write(ctx, "ledger/LATEST", []byte(next.Batch)); err != nil {
				t.Fatal(err)
			}
			host := filepath.Join("raw", stageCapture().Host.String())
			var err error
			switch fault {
			case "truncated manifest":
				_, err = b.Write(ctx, "manifest.json", []byte("{"))
			case "missing capture":
				err = s.root.Remove(filepath.ToSlash(host))
			case "missing proof":
				next.Inputs = nil
				_, err = b.WriteJSON(ctx, "manifest.json", next)
			case "wrong generation":
				// This generation is individually valid but belongs to the previous batch.
				err = snapshot.WriteDir(ctx, filepath.Join(s.Root(), host), stageCapture())
			case "truncated capture":
				_, err = s.root.Write(ctx, filepath.ToSlash(filepath.Join(host, "01-show-clock.txt")), nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenContext(ctx, s.Root()); err == nil {
				t.Error("discarded backup while committed files were incomplete")
			}
			assertStagedCapture(t, filepath.Join(s.inputDir(), "old"))
		})
	}
}

// Readers cannot enter the window while a writer has prepared its metrics
// but has not published LATEST or finished applying retention.
func TestMetricsWindowPinsPublishedBatches(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	s, err := OpenContext(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1000, 0)
	parent, err := s.Save(ctx, at, "source", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		lock, err := s.lockPublished(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err := s.preparePublication(); err != nil {
			t.Fatal(err)
		}
		b, err := nstore.NewBatch(filepath.Join(root, "ledger"), at.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		m := ledger.Manifest{At: at.Add(time.Second), Batch: filepath.Base(b.Root()), Schema: swtele.Schema}
		if err := s.writeBatch(ctx, b, &m, ledger.Manifest{}, nil, nil); err != nil {
			t.Fatal(err)
		}
		limited, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		if _, err := s.MetricsWindow(limited, "", 2, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("read prepared window: %v", err)
		}
		if _, err := s.root.Write(ctx, "ledger/LATEST", []byte(m.Batch)); err != nil {
			t.Fatal(err)
		}
		if err := s.recoverInputsLocked(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.root.Remove("ledger/" + parent.Batch); err != nil {
			t.Fatal(err)
		}
	}()
	got, err := s.MetricsWindow(ctx, "", 2, nil)
	if err != nil || len(got) != 1 || got[0].Batch == parent.Batch {
		t.Fatalf("window after retention: %v %v", got, err)
	}
}

func TestManagedRecoveryRejectsLinkedInputJournal(t *testing.T) {
	t.Parallel()
	for _, item := range []string{pendingInputs, "new", "old", "absent", "batch"} {
		t.Run(item, func(t *testing.T) {
			t.Parallel()
			root, external := t.TempDir(), t.TempDir()
			layout := CollectionLayout{Root: root, Batches: filepath.Join(root, "batches")}
			target := filepath.Join(root, "raw", pendingInputs)
			if item != pendingInputs {
				target = filepath.Join(target, item)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(external, target); err != nil {
				t.Fatal(err)
			}
			if _, err := layout.Open(t.Context(), false); err == nil {
				t.Fatal("accepted linked input journal")
			}
			if _, err := os.Lstat(target); err != nil {
				t.Fatalf("recovery ran before validation: %v", err)
			}
		})
	}
}
