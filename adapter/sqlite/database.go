// Package sqlite stores network declarations and asset observations for one environment.
package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite" // database/sql driver
	"modernc.org/sqlite/vfs"

	nstore "github.com/gatework/netops/store"
)

const databaseName = "swtele.db"

// ErrGenerationChanged means that a query could not return one stable database generation.
var ErrGenerationChanged = errors.New("sqlite: database generation changed")

// OpenWriter permits initialization only on an explicit write.
func OpenWriter(ctx context.Context, root string) (*sql.DB, error) {
	dir, err := nstore.Open(root)
	if err != nil {
		return nil, err
	}
	path, err := dir.Path(databaseName)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e == nil {
			e = f.Close()
		}
		if e != nil && !errors.Is(e, fs.ErrExist) {
			return nil, fmt.Errorf("sqlite: create database: %w", e)
		}
		st, err = os.Lstat(path)
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: inspect database: %w", err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("sqlite: expected a private regular database file")
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "rw")
	q.Set("_txlock", "immediate")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Add("_pragma", "busy_timeout(10000)")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("sqlite: open database: %w", err)
	}
	if err = db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: connect: %w", err)
	}
	return db, nil
}

type generation struct {
	info   os.FileInfo
	header []byte
}

// Read uses a read-only SQLite VFS with the WAL index in memory. Neither a closed
// WAL database nor an active WAL needs a writable -shm file. The VFS does not
// lock a concurrent writer, so discard any result spanning a file-generation change.
func Read(ctx context.Context, root string, query func(*sql.DB) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}
	st, err := nstore.OpenExisting(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	path, err := st.Path(databaseName)
	if err != nil {
		return err
	}
	for attempt := range 3 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("sqlite: %w", err)
		}
		before, err := generations(path)
		if err != nil {
			return err
		}
		if before[0].info == nil {
			if attempt > 0 {
				return fmt.Errorf("%w: %s disappeared during the read", ErrGenerationChanged, databaseName)
			}
			return nil
		}
		if before[2].info != nil {
			return errors.New("sqlite: rollback journal present; retry after the writer completes recovery")
		}
		readErr := readView(ctx, filepath.Dir(path), before[1].info == nil, query)
		after, err := generations(path)
		if err != nil {
			return err
		}
		if sameGenerations(before, after) {
			return readErr
		}
	}
	return fmt.Errorf("%w: unstable after three attempts", ErrGenerationChanged)
}

func readView(ctx context.Context, dir string, noWAL bool, query func(*sql.DB) error) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("sqlite: open data directory: %w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	name, view, err := vfs.New(root.FS())
	if err != nil {
		return fmt.Errorf("sqlite: register read-only view: %w", err)
	}
	defer func() { err = errors.Join(err, view.Close()) }()
	// Large historical joins may need temporary B-trees. The read-only VFS
	// cannot create their backing files, so keep each connection's scratch in memory.
	dsn := "file:" + databaseName + "?vfs=" + url.QueryEscape(name) + "&_pragma=locking_mode(EXCLUSIVE)&_pragma=query_only(ON)&_pragma=temp_store(MEMORY)"
	// A closed WAL-mode database has no log. Permit only this generation to open without
	// a journal file. A WAL appearing during the query invalidates and retries the result.
	if noWAL {
		dsn += "&immutable=1"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("sqlite: open read-only database: %w", err)
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlite: connect read-only: %w", err)
	}
	return query(db)
}

func generations(path string) (out [3]generation, err error) {
	for i, suffix := range []string{"", "-wal", "-journal"} {
		name := path + suffix
		info, err := os.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, fmt.Errorf("sqlite: inspect %s: %w", filepath.Base(name), err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return out, fmt.Errorf("sqlite: expected a private regular %s", filepath.Base(name))
		}
		f, err := os.Open(name)
		if err != nil {
			return out, fmt.Errorf("sqlite: open %s: %w", filepath.Base(name), err)
		}
		header := make([]byte, min(info.Size(), 100))
		_, err = io.ReadFull(f, header)
		if err = errors.Join(err, f.Close()); err != nil {
			return out, fmt.Errorf("sqlite: read generation: %w", err)
		}
		out[i] = generation{info, header}
	}
	return out, nil
}

func sameGenerations(a, b [3]generation) bool {
	for i, x := range a {
		y := b[i]
		if x.info == nil || y.info == nil {
			if x.info != y.info {
				return false
			}
			continue
		}
		if !os.SameFile(x.info, y.info) || x.info.Size() != y.info.Size() || !x.info.ModTime().Equal(y.info.ModTime()) || !bytes.Equal(x.header, y.header) {
			return false
		}
	}
	return true
}
