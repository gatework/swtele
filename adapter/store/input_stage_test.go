package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/swtele/ledger"
)

func TestStageInputsProtectsActiveCollectors(t *testing.T) {
	const helper = "SWTELE_TEST_INPUT_STAGE"
	if root := os.Getenv(helper); root != "" {
		stage := stagedCapture(t, root)
		// A second capture may still be in snapshot.WriteDir's private directory.
		if err := os.Mkdir(filepath.Join(stage.dir, ".192.0.2.2.1234"), 0700); err != nil {
			t.Fatal(err)
		}
		fmt.Println(filepath.Base(stage.dir))
		_, _ = io.Copy(io.Discard, os.Stdin)
		runtime.KeepAlive(stage)
		// Simulate an interrupted collector by exiting without closing the stage.
		return
	}
	t.Parallel()
	root := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestStageInputsProtectsActiveCollectors$")
	cmd.Env = append(os.Environ(), helper+"="+root)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	name, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(name, ".collect-inputs-") {
		t.Fatalf("child stage not ready: %q, %v", name, err)
	}
	dir := filepath.Join(root, strings.TrimSpace(name))
	active := stagedCapture(t, root)
	defer active.Close()
	assertStagedCapture(t, dir)
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	next := stagedCapture(t, root)
	defer next.Close()
	assertStagedCapture(t, active.dir)
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned stage survived a new collection: %v", err)
	}
}

func stagedCapture(t *testing.T, root string) *InputStage {
	t.Helper()
	s, err := OpenContext(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := s.StageInputs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Put(t.Context(), stageCapture()); err != nil {
		t.Fatal(err)
	}
	return stage
}

func stageCapture() capture.Capture {
	return capture.Capture{
		Host:    netip.MustParseAddr("192.0.2.1"),
		Outputs: []capture.Output{{Command: "show clock", Raw: "fixture", RecordedAt: time.Unix(1000, 0)}},
	}
}

func assertStagedCapture(t *testing.T, dir string) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "192.0.2.1", "01-show-clock.txt"))
	if err != nil || string(body) != "fixture" {
		t.Fatalf("active collector lost staged input: %v", err)
	}
}

func TestClosedInputStageCannotBeReused(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := OpenContext(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stage, err := s.StageInputs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stage.Put(ctx, stageCapture()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("closed stage accepted a capture: %v", err)
	}
	m := ledger.Manifest{At: time.Unix(1000, 0)}
	if _, err := stage.Publish(ctx, "", m, nil); !errors.Is(err, os.ErrClosed) {
		t.Errorf("closed stage published: %v", err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Latest(ctx); !errors.Is(err, ErrNoBatch) {
		t.Fatalf("closed stage changed LATEST: %v", err)
	}
}

func TestStageInputsCloseKeepsPublishedGeneration(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	stage := stagedCapture(t, root)
	defer stage.Close()
	m := ledger.Manifest{At: time.Unix(1000, 0)}
	if _, err := stage.Publish(ctx, "", m, nil); err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stage.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("closed stage still present: %v", err)
	}
	assertStagedCapture(t, filepath.Join(root, "raw"))
}

func TestStageInputsPreservesUnverifiedDirectories(t *testing.T) {
	t.Parallel()
	root, outside := t.TempDir(), t.TempDir()
	legacy := filepath.Join(root, ".collect-inputs-101")
	mismatch := filepath.Join(root, ".collect-inputs-102")
	linkedMarker := filepath.Join(root, ".collect-inputs-103")
	linkedDir := filepath.Join(root, ".collect-inputs-104")
	mixed := filepath.Join(root, ".collect-inputs-105")
	for _, path := range []string{legacy, mismatch, linkedMarker, mixed} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(mismatch, stageMarker), filepath.Base(legacy))
	write(filepath.Join(outside, stageMarker), filepath.Base(linkedDir))
	write(filepath.Join(outside, "linked-marker"), filepath.Base(linkedMarker))
	write(filepath.Join(mixed, stageMarker), filepath.Base(mixed))
	write(filepath.Join(mixed, "unrelated"), "keep")
	if err := os.Symlink(outside, linkedDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "linked-marker"), filepath.Join(linkedMarker, stageMarker)); err != nil {
		t.Fatal(err)
	}
	stage := stagedCapture(t, root)
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		legacy, mismatch, linkedMarker, linkedDir, filepath.Join(outside, stageMarker), filepath.Join(mixed, "unrelated"),
	} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("cleanup modified an unrelated path: %v", err)
		}
	}
}

func TestStageInputsClosePreservesReplacement(t *testing.T) {
	t.Parallel()
	stage := stagedCapture(t, t.TempDir())
	defer stage.Close()
	if err := os.Rename(stage.dir, stage.dir+"-moved"); err != nil {
		t.Skipf("platform does not allow renaming an active stage: %v", err)
	}
	if err := os.Mkdir(stage.dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage.dir, stageMarker), []byte(filepath.Base(stage.dir)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); !errors.Is(err, errStageChanged) {
		t.Fatalf("closing a replaced directory: %v", err)
	}
	if _, err := os.Lstat(stage.dir); err != nil {
		t.Fatalf("replacement stage was removed: %v", err)
	}
}

func TestStagePreparationFailurePreservesLiveInput(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	original := stagedCapture(t, root)
	defer original.Close()
	m, err := original.Publish(ctx, "", ledger.Manifest{At: time.Unix(1000, 0)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := original.store.StageInputs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	next := stageCapture()
	next.Outputs[0].Raw = "replacement"
	if err := stage.Put(ctx, next); err != nil {
		t.Fatal(err)
	}
	next.Host = next.Host.Next()
	if err := stage.Put(ctx, next); err != nil {
		t.Fatal(err)
	}
	// Fail the second private move after the first host has left the stage.
	if err := os.RemoveAll(filepath.Join(stage.dir, next.Host.String())); err != nil {
		t.Fatal(err)
	}
	_, err = stage.Publish(ctx, m.Batch, ledger.Manifest{At: time.Unix(1001, 0)}, nil)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing second input: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stage.dir, stageCapture().Host.String())); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("first input should already have moved: %v", err)
	}
	s, err := OpenContext(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if latest, err := s.Latest(ctx); err != nil || latest != m.Batch {
		t.Fatalf("latest=%q, want %q: %v", latest, m.Batch, err)
	}
	assertStagedCapture(t, filepath.Join(root, "raw"))
}

func TestCancelledPreparationPreservesStage(t *testing.T) {
	t.Parallel()
	stage := stagedCapture(t, t.TempDir())
	defer stage.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := stage.prepare(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled preparation: %v", err)
	}
	assertStagedCapture(t, stage.dir)
}
