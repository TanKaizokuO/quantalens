package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"quantalens/internal/lab"
)

func exec(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = run(args, &out, &errs)
	return code, out.String(), errs.String()
}

func TestVersionPrintsNotice(t *testing.T) {
	code, out, _ := exec(t, "--version")
	if code != 0 || !strings.Contains(out, "Experimental. Not audited. Not for production use.") {
		t.Errorf("exit %d: %q", code, out)
	}
}

// Every command that takes a host name says who may be scanned.
func TestHelpSaysWhoMayBeScanned(t *testing.T) {
	const want = "Scan only hosts you own or have written permission to test."
	for _, args := range [][]string{{"--help"}, {"scan", "--help"}, {"scan", "-h"}, {"scan", "127.0.0.1:1", "--help"}} {
		code, out, _ := exec(t, args...)
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("%v: exit %d without the notice: %q", args, code, out)
		}
	}
}

func TestUsageErrorsExit2(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"nonsense"},
		{"scan"},
		{"scan", "--json"},
		{"scan", "127.0.0.1"},
		{"scan", "127.0.0.1:1", "--nonsense"},
		{"scan", "127.0.0.1:1", "--timeout", "0s"},
		{"scan", "127.0.0.1:1", "--concurrency", "0"},
		{"scan", "127.0.0.1:1", "--timeout"},
		{"scan", "127.0.0.1:1", "--cbom"},
		{"scan", "127.0.0.1:1", "--cbom="},
		{"scan", "127.0.0.1:1", "--timestamp"},
		{"scan", "127.0.0.1:1", "127.0.0.1:1", "--cbom", "unused.json"},
	} {
		if code, out, errs := exec(t, args...); code != 2 || out != "" || errs == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}

func server(t *testing.T) string {
	t.Helper()
	addr, stop, err := lab.StartTLS([]tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS13)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return addr
}

func TestScanText(t *testing.T) {
	addr := server(t)
	code, out, errs := exec(t, "scan", addr)
	if code != 0 {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for _, want := range []string{addr + "  hybrid-preferred", "preferred:  X25519MLKEM768",
		"supported:  X25519MLKEM768, X25519", "certificate not verified"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// One inconclusive target gives exit 3, and the flags may follow the targets.
func TestScanJSONExit3(t *testing.T) {
	stub, stop, err := lab.StartStub(lab.Garbage())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	code, out, errs := exec(t, "scan", server(t), stub, "--json", "--timeout", "10s", "--concurrency=2")
	if code != 3 {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	var got report
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.CertificateVerification != "off" || len(got.Results) != 2 {
		t.Fatalf("report %+v", got)
	}
	if got.Results[0].Class != "hybrid-preferred" || got.Results[1].Class != "inconclusive" {
		t.Errorf("classes %s and %s", got.Results[0].Class, got.Results[1].Class)
	}
}

// The inventory is written for inconclusive targets too, and the exit code of
// the scan stays. A file that cannot be written is exit 1.
func TestScanWritesCBOM(t *testing.T) {
	stub, stop, err := lab.StartStub(lab.Garbage())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	hybrid := server(t)
	file := filepath.Join(t.TempDir(), "bom.json")
	if code, out, errs := exec(t, "scan", hybrid, stub, "--cbom", file); code != 3 || errs != "" {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"specVersion": "1.6"`, `"bom-ref": "tls:` + hybrid + `"`,
		`"bom-ref": "tls:` + stub + `"`, `"value": "inconclusive"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("inventory lacks %s:\n%s", want, data)
		}
	}
	missing := filepath.Join(t.TempDir(), "no", "bom.json")
	if code, _, errs := exec(t, "scan", hybrid, "--cbom", missing); code != 1 || errs == "" {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
}
