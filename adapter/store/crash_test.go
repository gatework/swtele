package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// Stop a separate publisher while it owns the ledger lock. The process
// cannot run any deferred cleanup or return an error to the writer.
func TestPublisherProcessLoss(t *testing.T) {
	const child = "SWTELE_TEST_CRASH_WRITER"
	if os.Getenv(child) == "1" {
		assertStagedCapture(t, "raw")
		pauseDuringPublication(t)
		return
	}
	t.Parallel()
	root := t.TempDir()
	store, err := OpenContext(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	raw := stageCapture()
	m, d := crashFixture(t, raw)
	parent, err := store.Publish(t.Context(), "", m, []*swtele.Device{d}, []capture.Capture{raw})
	if err != nil {
		t.Fatal(err)
	}
	next := stopPublisher(t, child, root)
	if next <= parent.Batch {
		t.Fatal("child did not reserve a new batch")
	}
	if body, err := os.ReadFile(filepath.Join(root, "raw", raw.Host.String(), "01-show-clock.txt")); err != nil || string(body) != "pending" {
		t.Fatalf("writer did not leave a partially installed generation: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	reopened, err := OpenContext(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := reopened.BatchesContext(ctx); err != nil || !slices.Equal(ids, []string{parent.Batch}) {
		t.Fatalf("wrong visible batches: %v, %v", ids, err)
	}
	assertStagedCapture(t, filepath.Join(root, "raw"))
	recovered, err := reopened.Publish(ctx, parent.Batch, m, []*swtele.Device{d}, []capture.Capture{raw})
	if err != nil || recovered.Batch <= next {
		t.Fatalf("cannot resume after interrupted publication %s: %s, %v", next, recovered.Batch, err)
	}
}

func crashFixture(t *testing.T, raw capture.Capture) (ledger.Manifest, *swtele.Device) {
	t.Helper()
	digest, err := ledger.InputDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	at := raw.RecordedAt()
	return ledger.Manifest{At: at, Inputs: map[string]evidence.Digest{raw.Host.String(): digest}}, swtele.New(device.Device{Mgmt: raw.Host}, at)
}

func pauseDuringPublication(t *testing.T) {
	t.Helper()
	s, err := OpenContext(t.Context(), ".")
	if err != nil {
		t.Fatal(err)
	}
	parent, err := s.Latest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	raw := stageCapture()
	raw.Outputs[0].Raw = "pending"
	m, d := crashFixture(t, raw)
	_, err = s.publish(t.Context(), parent, m, []*swtele.Device{d}, func(ctx context.Context) error {
		if err := s.installInputs(ctx, []capture.Capture{raw}); err != nil {
			return err
		}
		marker, err := os.ReadFile(filepath.Join(s.inputDir(), "batch"))
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(os.Stdout, string(marker)); err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		return errors.New("parent closed the pipe instead of stopping the publisher")
	})
	t.Fatalf("child publication returned: %v", err)
}

func stopPublisher(t *testing.T, child, root string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPublisherProcessLoss$")
	cmd.Dir = root
	cmd.Env = append(cmd.Environ(), child+"=1")
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	marker, readErr := bufio.NewReader(output).ReadString('\n')
	cancel()
	err = cmd.Wait()
	name := strings.TrimSpace(marker)
	if readErr != nil || !batchName.MatchString(name) || err == nil {
		t.Fatalf("child did not stop at the publication boundary: %q, read %v, exit %v", marker, readErr, err)
	}
	return name
}
