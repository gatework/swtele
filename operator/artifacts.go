package operator

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// The CLI accepts paths and may reopen them.
// Stage inputs through os.Root into a private directory, preserving observation times.
type artifacts struct {
	root, work string
	source     *os.Root
	report     string
	bytes      int64
	count      int
}

func (a *artifacts) init() error {
	if a.work != "" {
		return nil
	}
	if !filepath.IsAbs(a.root) {
		return errors.New("missing artifact root")
	}
	dir, err := os.MkdirTemp("", "swtele-operation-")
	if err != nil {
		return err
	}
	a.work = dir
	return nil
}

// Reject a replaced root as well as links encountered inside the artifact store.
func (a *artifacts) openRoot() (*os.Root, error) {
	info, err := os.Lstat(a.root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("invalid artifact directory")
	}
	r, err := os.OpenRoot(a.root)
	if err != nil {
		return nil, err
	}
	actual, err := r.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		_ = r.Close()
		return nil, errors.New("artifact directory changed")
	}
	return r, nil
}

func (a *artifacts) close() {
	if a.source != nil {
		_ = a.source.Close()
	}
	if a.work != "" {
		_ = os.RemoveAll(a.work)
	}
}

func (a *artifacts) input(ctx context.Context, ref string, allowDir bool) (string, error) {
	if !validRef(ref) {
		return "", errors.New("invalid artifact reference")
	}
	if err := a.init(); err != nil {
		return "", err
	}
	if a.source == nil {
		var err error
		a.source, err = a.openRoot()
		if err != nil {
			return "", err
		}
	}
	for part := path.Dir(ref); part != "."; part = path.Dir(part) {
		info, err := a.source.Lstat(part)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", errors.New("invalid artifact parent")
		}
	}
	info, err := a.source.Lstat(ref)
	if err != nil {
		return "", err
	}
	if info.IsDir() != allowDir {
		return "", errors.New("wrong artifact type")
	}
	local := a.local(ref)
	switch {
	case info.IsDir() && allowDir:
		err = fs.WalkDir(a.source.FS(), ref, func(name string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			a.count++
			if a.count > 8192 || !validRef(name) {
				return errors.New("invalid nested artifact")
			}
			if d.IsDir() {
				return os.MkdirAll(a.local(name), 0700) // #nosec G122 -- destination is private per-invocation staging; untrusted reads use os.Root.
			}
			return a.copy(ctx, name)
		})
	case info.Mode().IsRegular():
		err = a.copy(ctx, ref)
	default:
		return "", errors.New("unsupported artifact")
	}
	if err != nil {
		return "", err
	}
	return local, nil
}

func validRef(ref string) bool {
	if !fs.ValidPath(ref) || !filepath.IsLocal(ref) || ref == "." || strings.ContainsAny(ref, "\x00\r\n\\") {
		return false
	}
	for part := range strings.SplitSeq(ref, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}

func (a *artifacts) local(ref string) string {
	return filepath.Join(a.work, "in", filepath.FromSlash(ref))
}

func (a *artifacts) copy(ctx context.Context, ref string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dest := a.local(ref)
	if _, err := os.Stat(dest); err == nil {
		return nil
	}
	info, err := a.source.Lstat(ref)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("expected regular artifact")
	}
	src, err := a.source.Open(ref)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	const budget = 256 << 20
	if !os.SameFile(info, st) || !st.Mode().IsRegular() || st.Size() > budget-a.bytes {
		return errors.New("artifact limit exceeded")
	}
	if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return err
	}
	dst, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = src.Close() })
	n, e := io.Copy(dst, io.LimitReader(src, budget-a.bytes+1))
	stop()
	err = errors.Join(e, dst.Close())
	a.bytes += n
	if a.bytes > budget {
		return errors.New("artifact limit exceeded")
	}
	if err != nil {
		return err
	}
	return os.Chtimes(dest, st.ModTime(), st.ModTime())
}

// A report has one known filename and a fresh, server-assigned destination.
func (a *artifacts) publish(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(a.root, 0700); err != nil {
		return "", err
	}
	root, err := a.openRoot()
	if err != nil {
		return "", err
	}
	defer root.Close()
	ref := "swtele-" + rand.Text() + "-" + filepath.Base(a.report)
	src, err := os.Open(a.report)
	if err != nil {
		return "", err
	}
	defer src.Close()
	// Make the final reference visible only after all bytes have been written.
	stage := "." + ref
	dst, err := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Remove(stage) }()
	_, err = io.Copy(dst, src)
	if err = errors.Join(err, dst.Close(), ctx.Err()); err != nil {
		return "", err
	}
	return ref, root.Rename(stage, ref)
}
