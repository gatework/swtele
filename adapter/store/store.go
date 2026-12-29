// Package store publishes immutable ledger batches under a collection root.
// The latest pointer is published atomically after the devices and manifest.
// SDK callers using Open retain ledger/<id> and ledger/LATEST.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gofrs/flock"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	nstore "github.com/gatework/netops/v2/store"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// ErrNoBatch reports a store without batches, or an unknown batch.
var ErrNoBatch = ledger.ErrNoBatch

// deviceLimit bounds one device file; MAC tables of core switches are the
// largest part.
const deviceLimit = 256 << 20

// manifestLimit bounds the fleet index, neighbor claims and input fingerprints.
const manifestLimit = 16 << 20

// Store is the ledger area of the data directory.
type Store struct {
	root             *nstore.Store
	batchDir, latest string
	readOnly         bool
}

// Open opens (creating) the store at root.
func Open(root string) (*Store, error) {
	return OpenContext(context.Background(), root)
}

// OpenContext opens root and recovers interrupted cache promotion under the writer lock.
func OpenContext(ctx context.Context, root string) (*Store, error) {
	return CollectionLayout{Root: root}.Open(ctx, false)
}

// OpenReadOnly opens the committed file ledger without creating storage or recovering a writer.
func OpenReadOnly(root string) (*Store, error) {
	return CollectionLayout{Root: root}.Open(context.Background(), true)
}

// CollectionLayout keeps the raw inputs, their recovery markers and the batch
// pointer under one root. Batches, if set, must be an immediate child of Root.
type CollectionLayout struct {
	Root, Batches string
}

// Open recovers an interrupted publication under the writer lock. Read-only
// callers never create directories or promote a pending batch.
func (l CollectionLayout) Open(ctx context.Context, readOnly bool) (*Store, error) {
	batches, latest, err := l.paths()
	if err != nil {
		return nil, err
	}
	st := &Store{readOnly: readOnly, batchDir: batches, latest: latest}
	if readOnly {
		st.root, err = nstore.OpenExisting(l.Root)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return st, nil
	}
	st.root, err = nstore.Open(l.Root)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := st.recoverInputs(ctx); err != nil {
		return nil, fmt.Errorf("store: recover cached inputs: %w", err)
	}
	return st, nil
}

func (l CollectionLayout) paths() (batches, latest string, err error) {
	if l.Batches == "" {
		return "ledger", "ledger/LATEST", nil
	}
	rel, err := filepath.Rel(l.Root, l.Batches)
	if err != nil || rel == "." || !filepath.IsLocal(rel) || filepath.Base(rel) != rel {
		return "", "", errors.New("store: invalid collection batch directory")
	}
	// Recovery can rename and remove files. Check the existing transaction
	// before opening any store, even if the last process never wrote a marker.
	for _, item := range []string{"batch", "new", "old", "absent"} {
		path := filepath.Join(l.Root, "raw", pendingInputs, item)
		if err := bootstrap.CheckManagedPath(l.Root, path); err != nil {
			return "", "", err
		}
	}
	return rel, nstore.LatestDir("."), nil
}

// Root returns the store directory.
func (s *Store) Root() string {
	if s.root == nil {
		return ""
	}
	return s.root.Root()
}

// Save writes a new batch of devices and makes it the latest.
func (s *Store) Save(ctx context.Context, at time.Time, source string, devs []*swtele.Device, failed []string) (ledger.Manifest, error) {
	if s.readOnly {
		return ledger.Manifest{}, fs.ErrPermission
	}
	expected, err := s.latestOrEmpty(ctx)
	if err != nil {
		return ledger.Manifest{}, err
	}
	return s.Publish(ctx, expected, ledger.Manifest{At: at.UTC(), Source: source, Failed: failed}, devs, nil)
}

// Batches lists the batch names, oldest first.
func (s *Store) Batches() ([]string, error) { return s.BatchesContext(context.Background()) }

// BatchesContext lists published batch names and observes cancellation while waiting for the lock.
func (s *Store) BatchesContext(ctx context.Context) ([]string, error) {
	if s.root == nil {
		return []string{}, nil
	}
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	names, _, err := s.committedBatches(ctx, "", allBatches)
	return names, err
}

// Latest returns the latest batch name.
func (s *Store) Latest(ctx context.Context) (string, error) {
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	return s.latestLocked(ctx)
}

// Previous returns the batch before batch, or "" for the first.
func (s *Store) Previous(batch string) (string, error) {
	return s.PreviousContext(context.Background(), batch)
}

// PreviousContext finds the previous committed batch with cancellation.
func (s *Store) PreviousContext(ctx context.Context, batch string) (string, error) {
	all, err := s.BatchesContext(ctx)
	if err != nil {
		return "", err
	}
	i := slices.Index(all, batch)
	if i <= 0 {
		return "", nil
	}
	return all[i-1], nil
}

// Load reads a batch ("" for the latest) into a ledger.
func (s *Store) Load(ctx context.Context, batch string) (*ledger.Ledger, ledger.Manifest, error) {
	return s.load(ctx, batch, nil)
}

// LoadSelected reads only selected device observations and any requested direct peers.
func (s *Store) LoadSelected(ctx context.Context, batch string, sel ledger.Selection) (*ledger.Ledger, ledger.Manifest, error) {
	return s.load(ctx, batch, &sel)
}

// Prune removes the oldest batches beyond keep (keep <= 0 keeps all) and
// returns how many it removed. The latest batch is never removed.
func (s *Store) Prune(ctx context.Context, keep int) (int, error) {
	if s.readOnly {
		return 0, fs.ErrPermission
	}
	if keep <= 0 {
		return 0, nil
	}
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	all, latest, err := s.committedBatches(ctx, "", allBatches)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, b := range all {
		if len(all)-n <= keep {
			break
		}
		if b == latest {
			continue
		}
		if err := s.root.Remove(s.batchDir + "/" + b); err != nil {
			return n, fmt.Errorf("store: %w", err)
		}
		n++
	}
	return n, nil
}

// Manifest reads the manifest of batch.
func (s *Store) Manifest(ctx context.Context, batch string) (ledger.Manifest, error) {
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return ledger.Manifest{}, err
	}
	defer lock.Close()
	return s.readManifest(ctx, batch)
}

// SaveDerived writes a batch that is parent with fresh devices replaced
// or added, and makes it the latest. Devices left as they were are hard
// links to the parent's files (copies where links fail), so a refresh of
// a few devices costs their files only and pruning either batch leaves
// the other intact.
func (s *Store) SaveDerived(ctx context.Context, parent ledger.Manifest, at time.Time, fresh []*swtele.Device, dims []evidence.Dimension) (ledger.Manifest, error) {
	m := ledger.Manifest{
		At: at.UTC(), Parent: parent.Batch, Source: parent.Source,
		TrunkLimit: parent.TrunkLimit, ObservationSkew: parent.ObservationSkew,
		Refreshed: &ledger.Refreshed{Dims: dims},
	}
	return s.Publish(ctx, parent.Batch, m, fresh, nil)
}

func (s *Store) load(ctx context.Context, batch string, sel *ledger.Selection) (*ledger.Ledger, ledger.Manifest, error) {
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return nil, ledger.Manifest{}, err
	}
	// Hold through the device reads: retention can unlink the entire batch.
	defer lock.Close()
	return s.loadBatch(ctx, batch, sel)
}

// lockPublished serializes a named read or cache migration with the commit
// point. Callers already holding the writer lock use the read helpers directly.
func (s *Store) lockPublished(ctx context.Context) (io.Closer, error) {
	if s.readOnly {
		if s.root == nil {
			return nil, ErrNoBatch
		}
		path, err := s.root.Path(".locks/" + nstore.Name("ledger") + ".lock")
		if err != nil {
			return nil, err
		}
		lock := flock.New(path, flock.SetFlag(os.O_RDONLY))
		wait, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		ok, err := lock.TryRLockContext(wait, 50*time.Millisecond)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("store: read publication lock: %w", err)
		}
		if !ok && err == nil {
			return nil, fmt.Errorf("store: waiting for publication: %w", wait.Err())
		}
		// An offline copy may omit locks. Never expose staged batches or recover in a reader.
		if _, err = os.Lstat(s.inputDir()); !errors.Is(err, fs.ErrNotExist) {
			_ = lock.Close()
			if err != nil {
				return nil, fmt.Errorf("store: read publication lock: %w", err)
			}
			return nil, errors.New("store: a pending ledger publication requires recovery by a writer")
		}
		return lock, nil
	}
	lock, err := s.root.Lock(ctx, "ledger", 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := s.recoverInputsLocked(ctx); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("store: recover publication: %w", err)
	}
	return lock, nil
}

func (s *Store) loadBatch(ctx context.Context, batch string, sel *ledger.Selection) (*ledger.Ledger, ledger.Manifest, error) {
	if batch == "" {
		var err error
		if batch, err = s.latestLocked(ctx); err != nil {
			return nil, ledger.Manifest{}, err
		}
	}
	m, err := s.readManifest(ctx, batch)
	if err != nil {
		return nil, ledger.Manifest{}, err
	}
	if err := s.readReceipts(ctx, batch, &m); err != nil {
		return nil, ledger.Manifest{}, err
	}
	hosts := m.Devices
	if sel != nil {
		hosts = m.ReadHosts(*sel)
	}
	devs := make([]*swtele.Device, 0, len(hosts))
	for _, f := range hosts {
		d := &swtele.Device{}
		body, err := s.root.Read(ctx, s.batchDir+"/"+batch+"/devices/"+f+".json", deviceLimit)
		if err != nil {
			return nil, ledger.Manifest{}, fmt.Errorf("store: %w", err)
		}
		if evidence.DigestOf(body) != m.DeviceDigests[f] {
			return nil, ledger.Manifest{}, fmt.Errorf("store: device digest mismatch in %s/%s", batch, f)
		}
		if err := json.Unmarshal(body, d); err != nil {
			return nil, ledger.Manifest{}, fmt.Errorf("store: decode device in %s/%s: %w", batch, f, err)
		}
		if d.Identity.Mgmt.String() != f {
			return nil, ledger.Manifest{}, fmt.Errorf("store: device identity mismatch in %s/%s", batch, f)
		}
		if err := m.VerifyForwarding(d); err != nil {
			return nil, ledger.Manifest{}, err
		}
		devs = append(devs, d)
	}
	if sel != nil {
		return m.IndexedLedger(devs), m, nil
	}
	return ledger.New(m.Batch, m.At, devs), m, nil
}

func (s *Store) readManifest(ctx context.Context, batch string) (ledger.Manifest, error) {
	var m ledger.Manifest
	if batch == "" || batch != filepath.Base(batch) || strings.HasPrefix(batch, ".") {
		return m, fmt.Errorf("store: invalid batch %q", batch)
	}
	if err := s.root.ReadJSON(ctx, s.batchDir+"/"+batch+"/manifest.json", manifestLimit, &m); err != nil {
		if errors.Is(err, nstore.ErrNotFound) {
			return m, fmt.Errorf("%w: %s", ErrNoBatch, batch)
		}
		return m, fmt.Errorf("store: %w", err)
	}
	if m.Schema != swtele.Schema {
		return m, fmt.Errorf("%w: %s (schema %d)", ledger.ErrRebuildRequired, batch, m.Schema)
	}
	if m.Batch != batch || m.Index == nil || len(m.Devices) != len(m.Index) || len(m.DeviceDigests) != len(m.Devices) || m.Totals.Devices != len(m.Devices) {
		return m, fmt.Errorf("store: invalid device index in %s", batch)
	}
	for i, h := range m.Devices {
		ip, err := netip.ParseAddr(h)
		if err != nil || !m.DeviceDigests[h].Valid() || m.Index[h].Identity.Mgmt != ip || (i > 0 && m.Devices[i-1] >= h) {
			return m, fmt.Errorf("store: invalid indexed device %q in %s", h, batch)
		}
	}
	return m, nil
}

func (s *Store) readLatest(ctx context.Context) (string, error) {
	body, err := s.root.Read(ctx, s.latest, 1<<10)
	if errors.Is(err, nstore.ErrNotFound) {
		return "", ErrNoBatch
	}
	if err != nil {
		return "", fmt.Errorf("store: %w", err)
	}
	batch := strings.TrimSpace(string(body))
	if !batchName.MatchString(batch) {
		return "", fmt.Errorf("%w: invalid batch name", ledger.ErrInconsistentLatest)
	}
	return batch, nil
}

func (s *Store) latestLocked(ctx context.Context) (string, error) {
	_, latest, err := s.committedBatches(ctx, "", headOnly)
	if err == nil && latest == "" {
		return "", ErrNoBatch
	}
	return latest, err
}

type batchScan uint8

const (
	headOnly batchScan = iota
	allBatches
)

// committedBatches verifies the commit record under the publication lock.
// Only the journal's pending batch may have a manifest newer than LATEST.
// A missing LATEST is valid only before the first successful publication.
func (s *Store) committedBatches(ctx context.Context, pending string, scan batchScan) ([]string, string, error) {
	latest, err := s.latestOrEmpty(ctx)
	if err != nil {
		return nil, "", err
	}
	names, err := s.root.List(s.batchDir)
	if err != nil {
		return nil, "", fmt.Errorf("store: %w", err)
	}
	// List is sorted. Walk backwards so a head check normally stats just
	// one manifest, even with a long retained history.
	var head string
	var out []string
	for _, n := range slices.Backward(names) {
		if err := ctx.Err(); err != nil {
			return nil, "", fmt.Errorf("store: scan batches: %w", err)
		}
		if !batchName.MatchString(n) {
			continue
		}
		path, err := s.root.Path(s.batchDir + "/" + n + "/manifest.json")
		if err != nil {
			return nil, "", fmt.Errorf("store: %w", err)
		}
		if info, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, "", fmt.Errorf("store: %w", err)
		} else if !info.Mode().IsRegular() {
			return nil, "", fmt.Errorf("%w: invalid manifest in %s", ledger.ErrInconsistentLatest, n)
		}
		if n == pending && pending != latest {
			continue
		}
		if head == "" {
			head = n
			if scan == headOnly {
				break
			}
		}
		out = append(out, n)
	}
	if latest == "" && head != "" {
		return nil, "", ledger.ErrMissingLatest
	}
	if latest != head || pending != "" && latest > pending {
		return nil, "", ledger.ErrInconsistentLatest
	}
	slices.Reverse(out)
	return out, latest, nil
}

func linkOrCopy(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return fmt.Errorf("create device directory: %w", err)
	}
	if err := os.Link(from, to); err == nil {
		return nil
	}
	in, err := os.Open(from)
	if err != nil {
		return fmt.Errorf("open parent device: %w", err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create derived device: %w", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return fmt.Errorf("copy parent device: %w", err)
	}
	if err := errors.Join(out.Sync(), out.Close()); err != nil {
		return fmt.Errorf("persist derived device: %w", err)
	}
	return nil
}
