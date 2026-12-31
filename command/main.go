// Package command provides the shared process entry point for swtele.
package command

import (
	"context"
	"os"

	"github.com/spf13/cobra"

	ncboot "github.com/gatework/net-connector/bootstrap"

	nboot "github.com/gatework/netops/v2/bootstrap"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/swtele/internal/cli"
)

// Main runs one swtele invocation.
func Main(args []string) int {
	return mainArgs(args, false)
}

// MainSuite runs the same read and collection commands behind netops swtele.
func MainSuite(args []string) int {
	return mainArgs(args, true)
}

func mainArgs(args []string, suite bool) int {
	entry := cli.Prepare(args)
	commands := Commands
	if suite {
		commands = SuiteCommands
	}
	return ncli.RunAppProcessArgs("swtele", entry.Args, commands, nil, func(ctx context.Context) int {
		return run(ctx, entry, suite)
	})
}

func run(ctx context.Context, entry cli.Entry, suite bool) int {
	args := entry.Args
	home, _ := os.UserHomeDir()
	env := cli.Env{Suite: suite, Stdout: os.Stdout, Stderr: os.Stderr, Environ: nboot.Environ(os.Environ()), Home: home}
	if foregroundCollection(args, env.Environ) {
		// Resolve the worker count after Cobra and environment settings agree.
		env.CollectionLimits = ncboot.LocalCollection
	} else if ncli.ProcessOptions(cli.OperatorCommands, args).Command == "watch" {
		var limits ncboot.ServiceLimits
		env.WatchLimits = limits.Local
	} else {
		var limits ncboot.ServiceLimits
		limited, err := limits.Local(ctx)
		if err != nil {
			return ncli.ExitCode(err)
		}
		ctx = limited
	}
	return entry.Run(ctx, env)
}

func foregroundCollection(args []string, env map[string]string) bool {
	return env["GATEWORK_SERVICE_LIMITS"] != "1" && ncli.ProcessOptions(cli.OperatorCommands, args).Command == "collect"
}

// Commands exposes a fresh tree for offline discovery without starting the application.
func Commands() *cobra.Command { return cli.OperatorCommands() }

// SuiteCommands keeps offline examples copyable when mounted below netops.
func SuiteCommands() *cobra.Command {
	root := Commands()
	ncli.SetHelpProgram(root, "netops", "swtele")
	return root
}
