package cli

import (
	"context"
	"io"
	"os"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
)

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command {
	root := (&app{}).root()
	ncli.Configure(root)
	return root
}

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	return runLinked(ctx, nil, args, out, errOut)
}

// RunOperatorEnvironment executes one operation in the environment bound at startup.
// An empty network denotes the standalone default.
func RunOperatorEnvironment(ctx context.Context, network string, args []string, out, errOut io.Writer) int {
	return runLinked(ctx, &network, args, out, errOut)
}

func runLinked(ctx context.Context, network *string, args []string, out, errOut io.Writer) int {
	return runOperator(ctx, network, args, out, errOut, "", nil)
}

// RunExport writes the artifact and structured result from a single offline query.
func RunExport(ctx context.Context, network string, args []string, out, errOut io.Writer, format string, artifact io.Writer) int {
	return runOperator(ctx, &network, args, out, errOut, format, artifact)
}

func runOperator(ctx context.Context, network *string, args []string, out, errOut io.Writer, format string, artifact io.Writer) int {
	home, _ := os.UserHomeDir()
	environ := nboot.Environ(os.Environ())
	if network != nil {
		environ["GATEWORK_ENVIRONMENT"] = *network
	} else if environ["GATEWORK_HOME"] != "" {
		if name := ncli.InvocationEnvironment(OperatorCommands, args, ""); name != "" {
			environ["GATEWORK_ENVIRONMENT"] = name
		}
	}
	return Run(ctx, args, Env{Stdout: out, Stderr: errOut, Environ: environ, Home: home, existingInventory: true, boundEnvironment: network, exportFormat: format, exportOut: artifact})
}
