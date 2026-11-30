package snapshot

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/capture"
	nsnap "github.com/gatework/netops/store/snapshot"
)

// netops v0.10 writes numbered sidecars and reads them in filename order.
// For imports the numbering can be sparse or padded by a different writer.
// Use the actual names, leaving unnumbered legacy layouts in reader order.
func readNumbered(ctx context.Context, dir string) (capture.Capture, error) {
	if err := ctx.Err(); err != nil {
		return capture.Capture{}, fmt.Errorf("read source: %w", err)
	}
	before, err := os.Stat(dir)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("inspect source before reading: %w", err)
	}
	c, err := nsnap.ReadDir(ctx, dir)
	if err != nil || len(c.Outputs) < 2 {
		return c, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("list numbered outputs: %w", err)
	}
	type slot struct{ number, read int }
	order := make([]slot, 0, len(c.Outputs))
	numbered := true
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "-")
		number, err := strconv.Atoi(prefix)
		if !ok || err != nil || number < 0 {
			numbered = false
		}
		order = append(order, slot{number, len(order)})
	}
	after, err := os.Stat(dir)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("inspect source after reading: %w", err)
	}
	if len(order) != len(c.Outputs) || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		return capture.Capture{}, errors.New("snapshot: directory changed while reading numbered outputs")
	}
	byNumber := func(a, b slot) int { return cmp.Compare(a.number, b.number) }
	if !numbered || slices.IsSortedFunc(order, byNumber) {
		return c, nil
	}
	slices.SortStableFunc(order, byNumber)
	outputs := make([]capture.Output, len(order))
	for i, s := range order {
		outputs[i] = c.Outputs[s.read]
	}
	return withOutputs(c, outputs), nil
}

// restoreStoredOrder inverts WriteDir's %02d sequence after Store.Load
// has verified the private cache under its lock, including recovered .old
// directories. Filename order first differs from write order at 100.
func restoreStoredOrder(c capture.Capture) capture.Capture {
	if len(c.Outputs) < 100 {
		return c
	}
	type slot struct {
		prefix string
		index  int
	}
	slots := make([]slot, len(c.Outputs))
	for i := range slots {
		slots[i] = slot{fmt.Sprintf("%02d", i+1), i}
	}
	slices.SortFunc(slots, func(a, b slot) int { return strings.Compare(a.prefix, b.prefix) })
	outputs := make([]capture.Output, len(slots))
	for i, s := range slots {
		outputs[s.index] = c.Outputs[i]
	}
	return withOutputs(c, outputs)
}

// netops derives the capture prompt from the last nonempty answer prompt.
func withOutputs(c capture.Capture, outputs []capture.Output) capture.Capture {
	c.Outputs, c.Prompt = outputs, ""
	for _, o := range slices.Backward(outputs) {
		if o.Prompt != "" {
			c.Prompt = o.Prompt
			break
		}
	}
	return c
}
