package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtures = "../../testdata/diff/"

func TestDiffExitCodes(t *testing.T) {
	oldFile, newFile := fixtures+"a-old.json", fixtures+"a-new.json"
	bad := filepath.Join(t.TempDir(), "bad\x1b.json")
	if err := os.WriteFile(bad, []byte(`{"bomFormat":"CycloneDX","x\u001b":1,"x\u001b":2}`), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		args []string
		want int
	}{
		{[]string{oldFile, newFile}, 1},
		{[]string{oldFile, newFile, "--fail-on", "any"}, 1},
		{[]string{"--fail-on=none", oldFile, newFile}, 0},
		{[]string{oldFile, oldFile}, 0},
		{[]string{fixtures + "pass-old.json", fixtures + "pass-new.json"}, 0},
		{[]string{fixtures + "pass-old.json", fixtures + "pass-new.json", "--fail-on", "any"}, 1},
		{[]string{oldFile, bad}, 2},
		{[]string{bad, newFile, "--fail-on", "none"}, 2},
		{[]string{oldFile, fixtures + "missing.json"}, 2},
		{[]string{oldFile}, 2},
		{[]string{oldFile, newFile, newFile}, 2},
		{[]string{oldFile, newFile, "--fail-on", "never"}, 2},
		{[]string{oldFile, newFile, "--nonsense"}, 2},
		{[]string{"--help"}, 0},
	}
	for _, test := range tests {
		code, out, errs := exec(t, append([]string{"diff"}, test.args...)...)
		if code != test.want {
			t.Errorf("%q: exit %d, want %d: %s%s", test.args, code, test.want, out, errs)
		}
		if code == 2 && (out != "" || errs == "") {
			t.Errorf("%q: stdout %q, stderr %q", test.args, out, errs)
		}
		if strings.Contains(out+errs, "\x1b") {
			t.Errorf("%q: control characters in the output", test.args)
		}
	}
}

// The key case: the gate fails and names the endpoint that lost hybrid, and
// only that one.
func TestDiffNamesTheEndpoint(t *testing.T) {
	code, out, _ := exec(t, "diff", fixtures+"a-old.json", fixtures+"a-new.json")
	if code != 1 || !strings.Contains(out, "tls:a.example:443  hybrid-lost") || strings.Contains(out, "b.example") ||
		!strings.Contains(out, "gate FAILED") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	code, out, _ = exec(t, "diff", fixtures+"a-old.json", fixtures+"a-new.json", "--json")
	var got struct {
		Passed   bool
		Findings []struct{ Severity, Rule, Endpoint string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if code != 1 || got.Passed || len(got.Findings) == 0 || got.Findings[0].Endpoint != "tls:a.example:443" {
		t.Errorf("exit %d: %s", code, out)
	}
}
