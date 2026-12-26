// Command quantalens shows which TLS servers really use post-quantum hybrid
// key exchange.
//
// Experimental. Not audited. Not for production use.
package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"quantalens/internal/probe"
)

const (
	version = probe.Version
	notice  = "Experimental. Not audited. Not for production use."
)

const usage = `quantalens shows which TLS servers really use post-quantum hybrid key exchange.
` + notice + `

Usage:
  quantalens scan HOST:PORT... [--timeout 5s] [--concurrency 4] [--json]
                  [--cbom FILE [--timestamp]]
  quantalens diff OLD NEW [--fail-on regression|any|none] [--json]
  quantalens --version
  quantalens --help

` + authorised + `
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main without the process: it returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(context.Background(), args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "--version", "-version", "version":
		fmt.Fprintf(stdout, "quantalens %s\n%s\n", version, notice)
		return 0
	case "--help", "-help", "-h", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "quantalens: unknown command %q\n\n%s", args[0], usage)
	return 2
}
