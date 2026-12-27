package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	nsnap "github.com/gatework/netops/v2/store/snapshot"
)

func TestNumberedSnapshotPreservesCommandOrder(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	s, err := nsnap.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	c := capture.Capture{Host: netip.MustParseAddr("192.0.2.1")}
	at := time.Unix(100, 0).UTC()
	for number := 1; number <= 101; number++ {
		cmd := fmt.Sprintf("display table %d", number)
		if number == 99 || number == 101 {
			cmd = "display repeated"
		}
		c.Prompt = fmt.Sprintf("<sw-%d>", number)
		o := capture.Output{Command: cmd, Raw: fmt.Sprint(number), RecordedAt: at, Duration: time.Millisecond,
			Prompt: c.Prompt, RecordedPrompts: &capture.Prompts{Before: c.Prompt, After: c.Prompt}}
		if number == 101 {
			o.Failure = failure.CodeTimeout
		}
		c.Outputs = append(c.Outputs, o)
	}
	if err := s.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	dir, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	check := func(got capture.Capture, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(c, got) {
			t.Fatalf("did not recover all responses in write order, final prompt %q (want %q)", got.Prompt, c.Prompt)
		}
		if o, ok := got.Output("display repeated"); !ok || o.Raw != "101" || o.Failure != failure.CodeTimeout {
			t.Fatalf("latest repeated command: %+v", o)
		}
		if _, ok := got.Answer("display repeated"); ok {
			t.Fatal("earlier success superseded the last failed command")
		}
	}
	check(dir.Load(t.Context(), c.Host))
	// The private cache can recover an interrupted directory replacement
	// from .old using the same netops writer format.
	hostDir := filepath.Join(root, c.Host.String())
	if err := os.Rename(hostDir, hostDir+".old"); err != nil {
		t.Fatal(err)
	}
	check(Cached(s).Load(t.Context(), c.Host))
}

func TestImportNumberingAndLegacyNames(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	host := netip.MustParseAddr("192.0.2.1")
	dir := filepath.Join(root, host.String())
	// Only unversioned imports can have sparse or arbitrary file names.
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, body := range []string{"first", "second", "third"} {
		stem := filepath.Join(dir, fmt.Sprintf("%02d-show", i+1))
		metadata, err := json.Marshal(nsnap.Sidecar{Command: "show", Success: true, Bytes: len(body), SHA256: string(evidence.DigestString(body))})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stem+".json", metadata, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stem+".txt", []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	src, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	rename := func(from, to string) {
		t.Helper()
		for _, ext := range []string{".json", ".txt"} {
			if err := os.Rename(filepath.Join(dir, from+ext), filepath.Join(dir, to+ext)); err != nil {
				t.Fatal(err)
			}
		}
	}
	checkLast := func(want string) {
		t.Helper()
		c, err := src.Load(t.Context(), host)
		if err != nil {
			t.Fatal(err)
		}
		if o, ok := c.Answer("show"); !ok || o.Raw != want {
			t.Fatalf("last answer %q, want %q", o.Raw, want)
		}
	}
	rename("01-show", "9-show")
	rename("02-show", "100-show")
	rename("03-show", "102-show")
	checkLast("third")
	rename("9-show", "z-legacy")
	checkLast("first") // this layout has no complete numeric sequence
	if err := os.WriteFile(filepath.Join(dir, "100-show.txt"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Load(t.Context(), host); !errors.Is(err, nsnap.ErrCorrupt) {
		t.Fatalf("corrupt input accepted: %v", err)
	}
}
