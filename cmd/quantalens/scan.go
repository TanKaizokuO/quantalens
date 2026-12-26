package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"quantalens/internal/probe"
)

const authorised = "Scan only hosts you own or have written permission to test."

const scanUsage = `Usage: quantalens scan HOST:PORT... [--timeout 5s] [--concurrency 4] [--json]

` + authorised + `

Asks each server which TLS 1.3 key exchange groups it uses. A group counts as
supported only when a ServerHello selects it with a key share of the right
length. Certificates are not verified: the scan only observes.

  --timeout      time limit for each connection (default 5s)
  --concurrency  targets scanned at the same time (default 4)
  --json         write JSON

Exit codes: 0 every target is classified, 2 usage error, 3 a target is
inconclusive.
`

// report is the JSON output of scan.
type report struct {
	Tool                    string         `json:"tool"`
	Version                 string         `json:"version"`
	Notice                  string         `json:"notice"`
	CertificateVerification string         `json:"certificate_verification"`
	Results                 []probe.Result `json:"results"`
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	usageError := func(message string) int {
		fmt.Fprintf(stderr, "quantalens scan: %s\n\n%s", message, scanUsage)
		return 2
	}
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	timeout := flags.Duration("timeout", 5*time.Second, "")
	concurrency := flags.Int("concurrency", 4, "")
	asJSON := flags.Bool("json", false, "")

	// flag stops at the first target, so parse again after each one.
	var names []string
	for len(args) > 0 {
		if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, scanUsage)
			return 0
		} else if err != nil {
			return usageError(err.Error())
		}
		rest := flags.Args()
		if len(rest) == 0 {
			break
		}
		if used := len(args) - len(rest); used > 0 && args[used-1] == "--" {
			names = append(names, rest...)
			break
		}
		names = append(names, rest[0])
		args = rest[1:]
	}
	switch {
	case len(names) == 0:
		return usageError("no target")
	case *timeout <= 0:
		return usageError("--timeout must be above zero")
	case *concurrency < 1 || *concurrency > 64:
		return usageError("--concurrency must be from 1 to 64")
	}
	var targets []probe.Target
	for _, name := range names {
		target, err := probe.ParseTarget(name)
		if err != nil {
			return usageError(err.Error())
		}
		targets = append(targets, target)
	}

	results := probe.ScanAll(ctx, targets, probe.Options{Timeout: *timeout, Concurrency: *concurrency})
	if *asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report{"quantalens", version, notice, "off", results}); err != nil {
			fmt.Fprintf(stderr, "quantalens scan: %v\n", err)
			return 1
		}
	} else {
		printResults(stdout, results)
	}
	for _, result := range results {
		if result.Class == probe.Inconclusive {
			return 3
		}
	}
	return 0
}

func printResults(w io.Writer, results []probe.Result) {
	for _, r := range results {
		fmt.Fprintf(w, "%s  %s\n", r.Target, r.Class)
		byStatus := map[probe.Status][]string{}
		for _, g := range r.Groups {
			byStatus[g.Status] = append(byStatus[g.Status], g.Name)
		}
		if r.PreferredGroup != "" {
			fmt.Fprintf(w, "  preferred:  %s\n", r.PreferredGroup)
		}
		for _, status := range []probe.Status{probe.Supported, probe.Refused, probe.Unknown} {
			if names := byStatus[status]; len(names) > 0 {
				fmt.Fprintf(w, "  %-11s %s\n", string(status)+":", strings.Join(names, ", "))
			}
		}
		if r.Confirm.CertSignature != "" {
			fmt.Fprintf(w, "  certificate signature: %s (certificate not verified)\n", r.Confirm.CertSignature)
		}
		if r.Conflict {
			fmt.Fprintln(w, "  conflict:   the connections disagree")
		}
		if r.Reason != "" {
			fmt.Fprintf(w, "  reason:     %s\n", r.Reason)
		}
	}
}
