package cli

import (
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
)

// Entry keeps preflight and execution on the same native command.
type Entry struct {
	Args    []string
	summary bool
}

// Prepare resolves only local read shortcuts. Explicit commands, metadata,
// retired commands and invalid global flags stay with the normal parser.
func Prepare(args []string) Entry {
	original := Entry{Args: args}
	if ncli.DiscoveryRequest(args) || slices.Contains(args, "--") {
		return original
	}
	root := OperatorCommands()
	flags := root.PersistentFlags()
	flags.SetOutput(io.Discard)
	flags.SetInterspersed(false)
	if err := flags.Parse(args); err != nil {
		return original
	}
	tail := flags.Args()
	if len(tail) == 0 {
		return Entry{Args: slices.Concat([]string{"duty", "--limit", "1"}, args), summary: true}
	}
	switch tail[0] {
	case "help", "completion", "commands", "__complete", "__completeNoDesc", "import", "diff", "rebuild", "batches":
		return original
	}
	for _, cmd := range root.Commands() {
		if cmd.Name() == tail[0] || cmd.HasAlias(tail[0]) {
			return original
		}
	}
	for _, arg := range tail {
		flag, _, _ := strings.Cut(arg, "=")
		switch flag {
		case "--live", "--collect", "--version":
			return original
		}
	}
	name := "diagnose"
	if len(tail) > 1 && swtele.ValidPortName(tail[1]) {
		// Never let a third operand turn an exact port into an OR selector.
		port, _, err := root.Find([]string{"port"})
		if err != nil || port.ParseFlags(tail) != nil || port.Flags().NArg() != 2 {
			return original
		}
		name = "port"
	}
	return Entry{Args: slices.Concat(args[:len(args)-len(tail)], []string{name}, tail)}
}

// A positional port always follows one exact device, never a selector.
func splitPortArg(cmd *cobra.Command, args []string, port *string) error {
	if len(args) < 2 {
		return nil
	}
	if cmd.Flags().Changed("port") {
		return invalid("位置参数和 --port 不能同时指定端口")
	}
	if len(args) != 2 || !swtele.ValidPortName(args[1]) {
		return invalid("请指定准确的接口名，例如 GE1/0/1")
	}
	if strings.TrimSpace(args[0]) == "" || strings.ContainsAny(args[0], "*?[]=, /\t\r\n") {
		return invalid("请指定唯一设备名、ID 或管理 IP")
	}
	*port = args[1]
	return nil
}

// A rendered outcome is already on stdout. Keep its domain status in the
// operation log without printing a second, generic error on stderr.
type reportedOutcomeError string

func (e reportedOutcomeError) Error() string        { return string(e) }
func (e reportedOutcomeError) ResultStatus() string { return string(e) }
func (e reportedOutcomeError) ExitStatus() int      { return term.ExitStatus(string(e)) }

func reportedStatus(status string) error {
	if term.ExitStatus(status) == term.ExitOK {
		return nil
	}
	return reportedOutcomeError(status)
}
