package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/swtele/ledger"
)

func TestReadsRequireConsistentPublication(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{"ledger", "batches"} {
		t.Run(dir, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			layout := CollectionLayout{Root: t.TempDir()}
			if dir == "batches" {
				layout.Batches = filepath.Join(layout.Root, dir)
			}
			writer, err := layout.Open(ctx, false)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := layout.Open(ctx, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []*Store{writer, reader} {
				if _, err := s.Latest(ctx); !errors.Is(err, ErrNoBatch) {
					t.Fatalf("empty latest: %v", err)
				}
				if names, err := s.BatchesContext(ctx); err != nil || len(names) != 0 {
					t.Fatalf("empty batches: %v %v", names, err)
				}
			}
			at := time.Unix(1700000000, 0)
			first, err := writer.Save(ctx, at, "first", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			last, err := writer.Save(ctx, at, "last", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(layout.Root, writer.latest)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			for _, pointer := range []string{"", first.Batch, "2030-01-01_00-00-00"} {
				if pointer != "" {
					if err := os.WriteFile(path, []byte(pointer), 0600); err != nil {
						t.Fatal(err)
					}
				}
				t.Logf("latest pointer %q", pointer)
				checkPublicationError(t, reader, first.Batch, last.Batch)
				checkPublicationError(t, writer, first.Batch, last.Batch)
			}
		})
	}
}

func checkPublicationError(t *testing.T, s *Store, first, last string) {
	t.Helper()
	ctx := t.Context()
	check := func(op string, err error) {
		t.Helper()
		if !errors.Is(err, ledger.ErrInconsistentLatest) {
			t.Errorf("%s (read-only %t): expected inconsistent publication, got %v", op, s.readOnly, err)
		}
	}
	_, err := s.Latest(ctx)
	check("latest", err)
	_, err = s.BatchesContext(ctx)
	check("batches", err)
	_, err = s.PreviousContext(ctx, last)
	check("previous", err)
	_, _, err = s.Load(ctx, "")
	check("load", err)
	_, _, err = s.LoadSelected(ctx, "", ledger.Selection{})
	check("selected", err)
	for _, batch := range []string{"", last} {
		_, err = s.MetricsWindow(ctx, batch, 2, nil)
		check("window", err)
	}
	if _, m, err := s.Load(ctx, first); err != nil || m.Batch != first {
		t.Errorf("named batch: %s %v", m.Batch, err)
	}
	if _, err := s.Metrics(ctx, first); err != nil {
		t.Errorf("named metrics: %v", err)
	}
}

func TestLatestWaitsForPublicationLock(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lock, err := s.lockPublished(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	limited, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := s.Latest(limited); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("latest during publication: %v", err)
	}
}

func TestReadOnlyHeadRequiresManifestFile(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	const batch = "2026-01-01_00-00-00"
	if err := os.MkdirAll(filepath.Join(root, "ledger", batch, "manifest.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ledger", "LATEST"), []byte(batch), 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReadOnly(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Latest(ctx); !errors.Is(err, ledger.ErrInconsistentLatest) {
		t.Errorf("directory treated as published manifest: %v", err)
	}
	if _, err := reader.BatchesContext(ctx); !errors.Is(err, ledger.ErrInconsistentLatest) {
		t.Errorf("directory listed as published manifest: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ".locks")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("read-only checks created lock files: %v", err)
	}
}
