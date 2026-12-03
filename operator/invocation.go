package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/artifact"

	domain "github.com/gatework/swtele/internal/cli"
)

// Accept nested local references and exclude hidden components and parent traversal.
const filePattern = "^[^./\\\\\\x00\\r\\n][^/\\\\\\x00\\r\\n]*(/[^./\\\\\\x00\\r\\n][^/\\\\\\x00\\r\\n]*)*$"

var batchID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
var numericFlags = map[string]bool{"cpu-above": true, "mem-above": true, "util-above": true, "rate-above": true, "margin-below": true, "abnormal-margin": true, "abnormal-spread": true, "hot": true}
var errInput = errors.New("invalid operation input")

type invocation struct {
	scope           scope
	files           *artifact.Workspace
	reportPath      string
	flags, operands []string
	render          string
}

func (c *invocation) prepare(ctx context.Context, id string, args fields) error {
	c.files = artifact.New(c.scope.artifacts, "swtele", artifact.Options{PreserveTimes: true})
	base := strings.TrimSuffix(strings.TrimSuffix(id, ".live"), ".collect")
	if err := c.bindArtifacts(ctx, id, args); err != nil {
		return err
	}
	if err := numericArguments(args); err != nil {
		return err
	}
	switch base {
	case "locate", "device":
		if err := c.targets(base, args); err != nil {
			return err
		}
	case "ledger.diff":
		if err := c.diff(args); err != nil {
			return err
		}
	}
	return c.artifactArguments(ctx, id, args)
}

func (c *invocation) bindArtifacts(ctx context.Context, id string, args fields) error {
	if !c.scope.bound && (args["file"] != nil || args["forwarding"] != nil || args["configs"] != nil || exportFormats[id] != nil) {
		env, _ := args["environment"].(string)
		home, _ := os.UserHomeDir()
		layout := bootstrap.Env{App: "swtele", Home: home, Environ: bootstrap.Environ(os.Environ())}
		name, source, _, err := layout.ApplicationEnvironment(ctx, env)
		if err != nil {
			return err
		}
		c.files = artifact.New(filepath.Join(layout.EnvironmentDir(name), "artifacts"), "swtele", artifact.Options{PreserveTimes: true})
		// Keep staged files and the invoked command in the same environment.
		c.scope.bound = true
		if source != "default" {
			c.scope.environment = name
		}
		delete(args, "environment")
	}
	return nil
}

func numericArguments(args fields) error {
	for key := range numericFlags {
		if v, ok := args[key]; ok {
			switch n := v.(type) {
			case float64:
				args[key] = strconv.FormatFloat(n, 'g', -1, 64)
			case int:
				args[key] = strconv.Itoa(n)
			case json.Number:
				args[key] = n.String()
			default:
				return errInput
			}
		}
	}
	return nil
}

func (c *invocation) artifactArguments(ctx context.Context, id string, args fields) error {
	if (strings.HasPrefix(id, "cache.import") || id == "settings.import.preview") && args["file"] == nil {
		return errInput
	}
	for _, key := range []string{"file", "forwarding", "configs"} {
		ref, exists := args[key]
		if !exists {
			continue
		}
		s, ok := ref.(string)
		if !ok {
			return errInput
		}
		kind := artifact.FileOnly
		if key == "configs" || strings.HasPrefix(id, "cache.import") {
			kind = artifact.DirectoryOnly
		}
		path, err := c.files.Stage(ctx, s, kind)
		if err != nil {
			return err
		}
		delete(args, key)
		if key == "file" {
			c.operands = append(c.operands, path)
		} else {
			c.flags = append(c.flags, "--"+key+"="+path)
		}
	}
	if formats := exportFormats[id]; formats != nil {
		format := formats[0]
		if v, ok := args["format"]; ok {
			var valid bool
			format, valid = v.(string)
			if !valid || !slices.Contains(formats, format) {
				return errInput
			}
		}
		delete(args, "format")
		if err := c.files.EnsureWork(); err != nil {
			return err
		}
		ext := exportExt[format]
		base := strings.TrimSuffix(id, ".export")
		c.reportPath = filepath.Join(c.files.WorkDir(), base+"."+ext)
		if base == "report" {
			c.flags = append(c.flags, "--export="+c.reportPath)
		} else {
			c.render = format
		}
	}

	return nil
}

func (c *invocation) targets(id string, args fields) error {
	if one, ok := args["target"]; ok {
		if args["targets"] != nil {
			return errInput
		}
		delete(args, "target")
		return c.target(one)
	}
	if id == "device" {
		return nil
	}
	switch list := args["targets"].(type) {
	case []string:
		for _, v := range list {
			if err := c.target(v); err != nil {
				return err
			}
		}
	case []any:
		for _, v := range list {
			if err := c.target(v); err != nil {
				return err
			}
		}
	}
	delete(args, "targets")
	if len(c.operands) == 0 {
		return errInput
	}
	return nil
}

func (c *invocation) target(v any) error {
	s, ok := v.(string)
	if !ok || len(c.operands) >= 256 || s == "" || len(s) > 4096 || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "\r\n\x00") {
		return errInput
	}
	c.operands = append(c.operands, s)
	return nil
}

func (c *invocation) diff(args fields) error {
	for _, key := range []string{"from", "to"} {
		v, ok := args[key]
		if !ok {
			continue
		}
		s, ok := v.(string)
		if !ok || !batchID.MatchString(s) {
			return errInput
		}
		if key == "to" && args["batch"] != nil && args["batch"] != s {
			return errInput
		}
		if key == "to" && len(c.operands) == 0 {
			args["batch"] = s
		} else {
			c.operands = append(c.operands, s)
		}
		delete(args, key)
	}
	return nil
}

func (c *invocation) run(ctx context.Context, args []string, out, errOut io.Writer) int {
	idx := slices.Index(args, "--")
	if idx < 0 {
		idx = len(args)
	}
	args = slices.Insert(args, idx, c.flags...)
	if len(c.operands) > 0 {
		args = append(args, "--")
		args = append(args, c.operands...)
	}
	if c.render != "" {
		file, err := os.OpenFile(c.reportPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return domain.ExitError
		}
		var code int
		if c.render == "json" {
			code = c.execute(ctx, args, io.MultiWriter(out, file), errOut)
		} else {
			code = domain.RunExport(ctx, c.scope.environment, args, out, errOut, c.render, file)
		}
		if err = file.Close(); err != nil {
			return domain.ExitError
		}
		return code
	}
	return c.execute(ctx, args, out, errOut)
}

var exportFormats = map[string][]string{
	"report.export":   {"json", "markdown", "text"},
	"topology.export": {"mermaid", "dot"},
	"discover.export": {"yaml"},
}
var exportExt = map[string]string{"json": "json", "markdown": "md", "text": "txt", "mermaid": "mmd", "dot": "dot", "yaml": "yaml"}

func (c *invocation) execute(ctx context.Context, args []string, out, errOut io.Writer) int {
	if c.scope.bound {
		return domain.RunOperatorEnvironment(ctx, c.scope.environment, args, out, errOut)
	}
	return domain.RunOperation(ctx, args, out, errOut)
}

func (c *invocation) finish(ctx context.Context, doc fields) (fields, error) {
	if c.files.WorkDir() == "" {
		return doc, nil
	}
	if c.reportPath != "" && doc["result"] != nil && doc["status"] != "invalid" && doc["status"] != "interrupted" {
		if info, err := os.Stat(c.reportPath); err == nil && info.Size() > 0 {
			ref, err := c.files.PublishFile(ctx, filepath.Base(c.reportPath))
			if err != nil {
				return nil, err
			}
			doc["artifacts"] = []string{ref}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	prefix := filepath.Join(c.files.WorkDir(), "in") + string(filepath.Separator)
	quoted := strconv.Quote(prefix)
	body = bytes.ReplaceAll(body, []byte(quoted[1:len(quoted)-1]), nil)
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var clean fields
	if err = dec.Decode(&clean); err != nil {
		return nil, fmt.Errorf("decode receipt: %w", err)
	}
	return clean, nil
}
