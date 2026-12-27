// Command swtele builds the runtime ledger of network devices and answers
// operations questions on it: where an endpoint attaches, which links
// lose light or grow errors, which stacks lack split protection.
package main

import (
	"context"
	"os"

	ncboot "github.com/gatework/net-connector/bootstrap"

	nboot "github.com/gatework/netops/v2/bootstrap"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/swtele/internal/cli"
)

func main() {
	os.Exit(ncli.RunAppProcess("swtele", cli.OperatorCommands, nil, run))
}

func run(ctx context.Context) int {
	var limits ncboot.ServiceLimits
	ctx, err := limits.Local(ctx)
	if err != nil {
		return ncli.ExitCode(err)
	}
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, os.Args[1:], cli.Env{Stdout: os.Stdout, Stderr: os.Stderr, Environ: nboot.Environ(os.Environ()), Home: home})
}
