package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/report"
	"github.com/gatework/netops/v2/report/render"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

func reportFileFormat(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".txt":
		return "text", nil
	case ".md":
		return "markdown", nil
	case ".json":
		return "json", nil
	default:
		return "", invalid("--export 支持 .txt、.md 和 .json 文件")
	}
}

func renderReport(w io.Writer, format string, doc report.Document, freshness *queryFreshness) error {
	switch format {
	case "markdown", "md":
		return render.Markdown(w, doc)
	case "json":
		return ncli.WriteResult(w, "swtele.report.v1", doc, freshness)
	case "text", "table":
		return render.Text(w, doc)
	default:
		return fmt.Errorf("%w: %s", errFormat, format)
	}
}

func exportReport(ctx context.Context, path, format string, doc report.Document, freshness *queryFreshness, code int) error {
	var b bytes.Buffer
	output := term.NewCommandOutput(&b)
	if err := renderReport(output, format, doc, freshness); err != nil {
		return err
	}
	output.Finish(&code)
	_, err := disk.WriteFile(ctx, path, b.Bytes())
	return err
}
