package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// longest is the most of one text from a file that is printed.
const longest = 500

// Clean removes control and formatting characters, so that a file cannot move
// the cursor, hide a line or forge one. It also cuts very long texts.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > longest {
		s = string(runes[:longest]) + "..."
	}
	return s
}

// Text writes the report for a person.
func Text(w io.Writer, report Report, on FailOn) error {
	var out strings.Builder
	if report.Weaker != "" {
		fmt.Fprintln(&out, Clean(report.Weaker))
	}
	regressions := 0
	for _, f := range report.Findings {
		if f.Severity == Regression {
			regressions++
		}
		where := Clean(f.Endpoint)
		if where == "" {
			where = "(inventory)"
		}
		fmt.Fprintf(&out, "%-10s  %s  %s: %s\n", f.Severity, where, f.Rule, Clean(f.Message))
	}
	if len(report.Findings) == 0 {
		fmt.Fprintln(&out, "no differences")
	}
	verdict := "passed"
	if report.Fails(on) {
		verdict = "FAILED"
	}
	fmt.Fprintf(&out, "gate %s (--fail-on %s): %d regression(s)\n", verdict, on, regressions)
	_, err := io.WriteString(w, out.String())
	return err
}

// JSON writes the report for a program.
func JSON(w io.Writer, report Report, on FailOn) error {
	findings := []Finding{}
	for _, f := range report.Findings {
		f.Endpoint, f.Message = Clean(f.Endpoint), Clean(f.Message)
		findings = append(findings, f)
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(struct {
		FailOn   FailOn    `json:"fail_on"`
		Passed   bool      `json:"passed"`
		Weaker   string    `json:"weaker_comparison,omitempty"`
		Findings []Finding `json:"findings"`
	}{on, !report.Fails(on), report.Weaker, findings})
}
