package sqlite_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/gatework/swtele/adapter/sqlite"
)

func TestLocalReadsWithAndWithoutActiveWAL(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	db, err := sqlite.OpenWriter(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	for _, stmt := range []string{"PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0", "CREATE TABLE sample(v INTEGER)", "INSERT INTO sample VALUES(1)", "PRAGMA wal_checkpoint(TRUNCATE)", "INSERT INTO sample VALUES(2)"} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if wal, err := os.Stat(filepath.Join(root, "swtele.db-wal")); err != nil || wal.Size() == 0 {
		t.Fatal("fixture requires uncheckpointed WAL")
	}
	readProtected(t, root, func() { verifySum(ctx, t, root, 3) })
	// An exported active database can contain the WAL without a shared memory file.
	export := t.TempDir()
	for _, name := range []string{"swtele.db", "swtele.db-wal"} {
		body, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(export, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	readProtected(t, export, func() { verifySum(ctx, t, export, 3) })
	// A writer completing during the read invalidates the first observation.
	var calls, sum int
	err = sqlite.Read(ctx, root, func(reader *sql.DB) error {
		calls++
		if err := reader.QueryRowContext(ctx, "SELECT sum(v) FROM sample").Scan(&sum); err != nil {
			return err
		}
		if calls == 1 {
			_, err := db.ExecContext(ctx, "INSERT INTO sample VALUES(4)")
			return err
		}
		return nil
	})
	if err != nil || calls != 2 || sum != 7 {
		t.Fatalf("generation retry: %d reads, sum %d: %v", calls, sum, err)
	}

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(filepath.Join(root, "swtele.db"+s)); !os.IsNotExist(err) {
			t.Fatal("expected closed WAL without sidecars", s, err)
		}
	}
	readProtected(t, root, func() { verifySum(ctx, t, root, 7) })
}

func TestReadReportsDisappearingDatabase(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	writer, err := sqlite.OpenWriter(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ExecContext(ctx, "CREATE TABLE sample(v); INSERT INTO sample VALUES(17)"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	var observed, calls int
	err = sqlite.Read(ctx, root, func(db *sql.DB) error {
		calls++
		if err := db.QueryRowContext(ctx, "SELECT v FROM sample").Scan(&observed); err != nil {
			return err
		}
		return os.Rename(filepath.Join(root, "swtele.db"), filepath.Join(root, "moved.db"))
	})
	if !errors.Is(err, sqlite.ErrGenerationChanged) || calls != 1 || observed != 17 {
		t.Fatalf("lost database: observed=%d calls=%d error=%v", observed, calls, err)
	}
	if err := sqlite.Read(ctx, root, func(*sql.DB) error { t.Fatal("first read of absent main entered callback"); return nil }); err != nil {
		t.Fatal(err)
	}
}

func verifySum(ctx context.Context, t *testing.T, root string, want int) {
	t.Helper()
	got := 0
	err := sqlite.Read(ctx, root, func(db *sql.DB) error { return db.QueryRowContext(ctx, "SELECT sum(v) FROM sample").Scan(&got) })
	if err != nil || got != want {
		t.Fatalf("read-only WAL result %d want %d: %v", got, want, err)
	}
}

func readProtected(t *testing.T, root string, read func()) {
	t.Helper()
	snapshot := func() map[string]string {
		t.Helper()
		m := map[string]string{}
		files, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			p := filepath.Join(root, f.Name())
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			st, err := f.Info()
			if err != nil {
				t.Fatal(err)
			}
			m[f.Name()] = fmt.Sprintf("%x %d", sha256.Sum256(b), st.ModTime().UnixNano())
		}
		return m
	}
	before := snapshot()
	for name := range before {
		p := filepath.Join(root, name)
		if err := os.Chmod(p, 0400); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(p, 0600)
	}
	if err := os.Chmod(root, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(root, 0700)
	read()
	if after := snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatalf("query changed its read-only inputs: %v vs %v", before, after)
	}
}
