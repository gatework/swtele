// Package sqlite stores network declarations and asset observations for one environment.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	"github.com/gatework/netops/v2/store/environment"

	_ "modernc.org/sqlite" // database/sql driver

	nstore "github.com/gatework/netops/v2/store"
)

const databaseName = "swtele.db"

// ErrGenerationChanged means that a query could not return one stable database generation.
var ErrGenerationChanged = environment.ErrGenerationChanged

// OpenWriter permits initialization only on an explicit write.
func OpenWriter(ctx context.Context, root string) (*sql.DB, error) {
	if filepath.Ext(root) == ".sqlite" {
		name, err := environment.DatabaseName(root)
		if err != nil {
			return nil, err
		}
		return environment.OpenDomainWriter(ctx, root, name)
	}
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

// Read opens either a migrated environment file or a legacy archive directory.
// A changing SQLite generation discards the intermediate result and retries.
func Read(ctx context.Context, root string, query func(*sql.DB) error) error {
	path := root
	read := environment.Read
	if filepath.Ext(root) != ".sqlite" {
		if _, err := nstore.OpenExisting(root); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		path = filepath.Join(root, databaseName)
		read = environment.ReadSQLite
	}
	for attempt := range 3 {
		// Only an absent database means "no history". The query may itself
		// read a required pending ledger that disappeared during rotation.
		opened := false
		err := read(ctx, path, func(db *sql.DB) error {
			opened = true
			return query(db)
		})
		switch {
		case !opened && errors.Is(err, fs.ErrNotExist):
			if attempt == 0 {
				return nil
			}
			return fmt.Errorf("%w: disappeared during the read", ErrGenerationChanged)
		case errors.Is(err, ErrGenerationChanged):
			continue
		default:
			return err
		}
	}
	return fmt.Errorf("%w: unstable after three attempts", ErrGenerationChanged)
}
