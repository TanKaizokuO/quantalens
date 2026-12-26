package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"quantalens/internal/diff"
)

const diffUsage = `Usage: quantalens diff OLD NEW [--fail-on regression|any|none] [--json]

Compares two CycloneDX 1.6 inventories and connects to nothing. Endpoints that
quantalens wrote are matched by bom-ref. Everything else is compared by
algorithm name only, which is weaker, and the output says so.

Regressions: hybrid lost, hybrid no longer preferred, TLS 1.3 lost, endpoint
became inconclusive, new endpoint without hybrid, inconclusive endpoint that
now answers without hybrid, post-quantum name lost (name comparison). A removed
endpoint is reported and is no regression, unless the new file has no endpoint
at all: then the gate fails.

  --fail-on  regression (default), any difference, or none
  --json     write JSON

Exit codes: 0 gate passed, 1 gate failed, 2 bad input or usage error.
`

func runDiff(args []string, stdout, stderr io.Writer) int {
	usageError := func(message string) int {
		fmt.Fprintf(stderr, "quantalens diff: %s\n\n%s", diff.Clean(message), diffUsage)
		return 2
	}
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	failOn := flags.String("fail-on", string(diff.FailOnRegression), "")
	asJSON := flags.Bool("json", false, "")
	files, err := parseInterleaved(flags, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, diffUsage)
		return 0
	} else if err != nil {
		return usageError(err.Error())
	}
	on := diff.FailOn(*failOn)
	switch {
	case len(files) != 2:
		return usageError("need the old and the new file")
	case on != diff.FailOnRegression && on != diff.FailOnAny && on != diff.FailOnNone:
		return usageError("--fail-on must be regression, any or none")
	}
	var inventories [2]diff.Inventory
	for i, name := range files {
		if inventories[i], err = diff.Load(name); err != nil {
			fmt.Fprintf(stderr, "quantalens diff: %s\n", diff.Clean(fmt.Sprintf("%s: %v", name, err)))
			return 2
		}
	}
	report := diff.Compare(inventories[0], inventories[1])
	write := diff.Text
	if *asJSON {
		write = diff.JSON
	}
	if err := write(stdout, report, on); err != nil {
		fmt.Fprintf(stderr, "quantalens diff: %v\n", err)
		return 2
	}
	if report.Fails(on) {
		return 1
	}
	return 0
}
