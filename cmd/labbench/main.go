// Command labbench runs QuantaLens and sslyze against the lab servers, whose
// behaviour is known, and writes what each answered and the accuracy table.
//
// It connects only to servers that it starts itself on 127.0.0.1.
//
// Experimental. Not audited. Not for production use.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"quantalens/internal/lab"
	"quantalens/internal/probe"
)

const (
	resultsFile = "docs/results/accuracy.json"
	reportFile  = "docs/accuracy.md"
	// timeout is the scanner's default time limit for one connection.
	timeout = 5 * time.Second
	// sslyzeLimit ends a sslyze run that does not end by itself.
	sslyzeLimit = 3 * time.Minute
)

// sslyzePackage is the one version that is measured. uvx fetches it.
const sslyzePackage = "sslyze==7.0.1"

var sslyzeArgs = []string{"--supported_groups", "--tls_config", "disable"}

func main() {
	keep := flag.String("keep", "", "keep the files that sslyze writes in this folder")
	flag.Parse()
	if err := bench(context.Background(), *keep); err != nil {
		fmt.Fprintf(os.Stderr, "labbench: %v\n", err)
		os.Exit(1)
	}
}

func bench(ctx context.Context, dir string) error {
	uv, err := output(ctx, "uv", "--version")
	if err != nil {
		return fmt.Errorf("uv is needed to run sslyze: %w", err)
	}
	// This also fetches sslyze on the first run.
	nassl, err := output(ctx, "uvx", "--from", sslyzePackage, "python", "-I", "-c",
		"import importlib.metadata as m; print(m.version('nassl'))")
	if err != nil {
		return fmt.Errorf("cannot run %s: %w", sslyzePackage, err)
	}
	if dir == "" {
		if dir, err = os.MkdirTemp("", "labbench-"); err != nil {
			return err
		}
		defer os.RemoveAll(dir)
	}

	results := Results{
		Date:     time.Now().UTC().Format("2006-01-02"),
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		QuantaLens: Tool{
			Version: probe.Version,
			With:    runtime.Version(),
			Command: fmt.Sprintf("quantalens scan --timeout %s 127.0.0.1:PORT", timeout),
		},
		Sslyze: Tool{
			With:    "nassl " + nassl + ", " + uv,
			Command: "uvx " + sslyzePackage + " " + strings.Join(sslyzeArgs, " ") + " --json_out=FILE 127.0.0.1:PORT",
		},
	}
	for _, scenario := range lab.Scenarios() {
		fmt.Fprintf(os.Stderr, "labbench: %s\n", scenario.Name)
		measured, version, err := measure(ctx, scenario, filepath.Join(dir, scenario.Name+".json"))
		if err != nil {
			return fmt.Errorf("%s: %w", scenario.Name, err)
		}
		results.Sslyze.Version = version
		results.Scenarios = append(results.Scenarios, measured)
	}
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(resultsFile, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(reportFile, []byte(Report(results)), 0o644)
}

// measure starts one server and asks both tools about it, one after the other.
func measure(ctx context.Context, scenario lab.Scenario, sslyzeFile string) (Measured, string, error) {
	addr, stop, err := scenario.Start()
	if err != nil {
		return Measured{}, "", err
	}
	defer stop()
	target, err := probe.ParseTarget(addr)
	if err != nil {
		return Measured{}, "", err
	}
	measured := labelled(scenario)
	scan := probe.Scan(ctx, target, probe.Options{Timeout: timeout})
	measured.QuantaLens = fromScan(scan, scenario.Asked())

	ctx, cancel := context.WithTimeout(ctx, sslyzeLimit)
	defer cancel()
	args := append([]string{sslyzePackage}, sslyzeArgs...)
	command := exec.CommandContext(ctx, "uvx", append(args, "--json_out="+sslyzeFile, addr)...)
	command.WaitDelay = 5 * time.Second
	// sslyze exits with 1 for some servers and still writes its results, so
	// the file decides.
	_, runErr := command.CombinedOutput()
	data, err := os.ReadFile(sslyzeFile)
	if err != nil {
		return Measured{}, "", errors.Join(errors.New("sslyze wrote no results"), runErr, err)
	}
	answer, version, err := fromSslyze(data, scenario.Asked())
	if err != nil {
		return Measured{}, "", err
	}
	measured.Sslyze = answer
	return measured, version, nil
}

func output(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, sslyzeLimit)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return strings.TrimSpace(string(out)), err
}
