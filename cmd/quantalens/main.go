// Command quantalens shows which TLS servers really use post-quantum hybrid
// key exchange.
//
// Experimental. Not audited. Not for production use.
package main

import (
	"fmt"
	"io"
	"os"
)

const (
	version = "0.1.0-dev"
	notice  = "Experimental. Not audited. Not for production use."
)

const usage = `quantalens shows which TLS servers really use post-quantum hybrid key exchange.
` + notice + `

Usage:
  quantalens --version
  quantalens --help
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
