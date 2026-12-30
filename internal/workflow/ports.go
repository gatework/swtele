package workflow

import (
	"context"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

// Source yields captures, such as a snapshot directory.
type Source interface {
	Hosts(ctx context.Context) ([]netip.Addr, error)
	Load(ctx context.Context, host netip.Addr) (capture.Capture, error)
	Name() string
}

// Decoder turns a capture into the device model, and a configuration into
// its intent.
type Decoder interface {
	Decode(ctx context.Context, id device.Device, c capture.Capture) (*swtele.Device, error)
	Overlay(ctx context.Context, dev *swtele.Device, text string, at time.Time) error
}

// Configs checks the source identity before yielding a bounded configuration.
// The time basis travels with the text so file timestamps cannot become observations.
type Configs interface {
	ConfigFor(ctx context.Context, id device.Device) (backup config.Backup, timeBasis string, err error)
}

// Publisher installs a batch atomically against its expected predecessor.
type Publisher interface {
	// Publish checks expectedLatest, replaces or inherits devices as specified by
	// the manifest, and retains the verified online inputs in the raw cache.
	Publish(ctx context.Context, expectedLatest string, m ledger.Manifest, devs []*swtele.Device, inputs []capture.Capture) (ledger.Manifest, error)
}

// LedgerReader loads published observations and their order.
type LedgerReader interface {
	Load(ctx context.Context, batch string) (*ledger.Ledger, ledger.Manifest, error)
	LoadSelected(ctx context.Context, batch string, sel ledger.Selection) (*ledger.Ledger, ledger.Manifest, error)
	PreviousContext(ctx context.Context, batch string) (string, error)
	BatchesContext(ctx context.Context) ([]string, error)
	Latest(ctx context.Context) (string, error)
	Manifest(ctx context.Context, batch string) (ledger.Manifest, error)
}

// MetricReader loads per-batch measurements.
type MetricReader interface {
	// Metrics returns stored metrics or re-derives a missing sidecar from this batch.
	Metrics(ctx context.Context, batch string) (metrics.Snapshot, error)
	SelectedMetricsWindow(ctx context.Context, batch string, n int, selection ledger.Selection) (metrics.Window, error)
}

// Ledgers composes the capabilities required by the application.
type Ledgers interface {
	LedgerReader
	Publisher
	MetricReader
	Prune(ctx context.Context, keep int) (int, error)
}

// Inventory names the devices of a source: identity, platform, site.
// Hosts it does not know keep their address as identity.
type Inventory interface {
	ByAddr(host netip.Addr) (device.Device, bool)
}

// History keeps endpoint attachments across batches. Records returns nil when
// the journal has not covered every publication through the specified batch.
type History interface {
	Record(ctx context.Context, m ledger.Manifest, seen []locate.Sighting, keep time.Duration) ([]locate.Move, error)
	Records(ctx context.Context, batch, ip, mac string) ([]locate.Record, error)
	Restore(ctx context.Context, m ledger.Manifest, records []locate.Record, keep time.Duration) error
}

// Collector returns captures from the selected devices in this invocation.
type Collector interface {
	Collect(ctx context.Context, selection device.Selector, parent *ledger.Ledger, events CollectionEvents) (CollectResult, error)
	Source() Source
}

// CollectionEvents observes the selected targets and the outcome of each
// device session before decoding and publishing the ledger.
type CollectionEvents struct {
	// Observe receives runtime and guarded configuration responses before a bounded group is released.
	Observe func(capture.Capture) error
	// Consume decodes each bounded group before the collector releases its raw captures.
	Consume func(capture.Capture, *cache.Receipt, NativeBackup, BackupReader) error
	// Prepare gathers same-round producer observations for the selected inventory members.
	Prepare func(context.Context, []device.Device) error
	// StartedAt bounds inputs shared with an upstream producer in this collection.
	StartedAt   time.Time
	RoundInputs func(context.Context, device.Device) (capture.Capture, []cache.CommandReceipt, error)
	Targets     func(int)
	Started     func(netip.Addr)
	Finished    func(netip.Addr, bool)
}

// NativePlan describes one inventory member's ordered runtime and guarded configuration reads.
// Conditional entries identify the driver templates expanded only after current feature discovery.
type NativePlan struct {
	Commands             []string `json:"commands,omitempty"`
	ConfigCommands       []string `json:"config_commands,omitempty"`
	Conditional          []string `json:"conditional,omitempty"`
	PreviouslyApplicable []string `json:"previously_applicable,omitempty"`
}

// InputStage writes accepted raw inputs to a private generation as each device
// finishes; its publication participates in the same batch compare-and-swap.
type InputStage interface {
	Put(ctx context.Context, raw capture.Capture) error
	Publish(ctx context.Context, expected string, manifest ledger.Manifest, devices []*swtele.Device) (ledger.Manifest, error)
	Close() error
}

// BackupReader retrieves the private configuration identified by its digest and byte count.
type BackupReader func(context.Context, swtele.ConfigurationBackup) (string, error)

// NativeBackup identifies the result of this round's verified configuration read.
type NativeBackup struct {
	// NotRequested distinguishes a runtime-only round from a missing backup.
	NotRequested bool
	Backup       *swtele.ConfigurationBackup
	Failure      failure.Code
}

// CollectResult summarizes a collection.
type CollectResult struct {
	ProjectionStatus string `json:"projection_status,omitempty"`
	CollectionID     string `json:"collection_id,omitempty"`
	// BackedUp counts verified running configurations bound to published native devices.
	BackedUp int `json:"backed_up"`
	// View holds the published fleet and its pinned counter baseline.
	View        *View                       `json:"-"`
	Captures    []capture.Capture           `json:"-"`
	Backups     map[netip.Addr]NativeBackup `json:"-"`
	BackupText  BackupReader                `json:"-"`
	Unsupported []string                    `json:"unsupported,omitempty"`
	Devices     int                         `json:"devices"`
	Collected   int                         `json:"collected"`
	Failed      []string                    `json:"failed,omitempty"`
	Partial     []string                    `json:"partial,omitempty"`
	Receipts    []cache.Receipt             `json:"receipts,omitempty"`
}
