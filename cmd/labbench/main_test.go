package main

import (
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"

	"quantalens/internal/lab"
	"quantalens/internal/probe"
)

// The saved files are output of sslyze 7.0.1 against lab servers, with the
// parts cut that the scorer does not read.
func sample(t *testing.T, name string, asked []string) Answer {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	answer, version, err := fromSslyze(data, asked)
	if err != nil {
		t.Fatal(err)
	}
	if version != "7.0.1" || answer.Class != notReported {
		t.Errorf("version %q, class %q", version, answer.Class)
	}
	return answer
}

func TestReadSslyzeOutput(t *testing.T) {
	got := sample(t, "sslyze-hybrid", lab.Questions)
	want := map[string]string{
		"X25519MLKEM768": yes, "SecP256r1MLKEM768": no, "SecP384r1MLKEM1024": no,
		"X25519": yes, "secp256r1": yes, "secp384r1": no, "secp521r1": no,
	}
	if !maps.Equal(got.Groups, want) {
		t.Errorf("%v", got.Groups)
	}

	// Without TLS 1.3 sslyze writes null for the post-quantum lists, and says
	// that there is no such key exchange.
	got = sample(t, "sslyze-tls12", []string{"X25519MLKEM768", "secp256r1"})
	if !maps.Equal(got.Groups, map[string]string{"X25519MLKEM768": no, "secp256r1": yes}) || got.Lists.SupportedPQ != nil {
		t.Errorf("%v %+v", got.Groups, got.Lists)
	}

	got = sample(t, "sslyze-no-connectivity", []string{"X25519MLKEM768", "X25519"})
	if !maps.Equal(got.Groups, map[string]string{"X25519MLKEM768": noAnswer, "X25519": noAnswer}) ||
		!strings.HasPrefix(got.Said, "no connectivity") || strings.Contains(got.Said, "/home/") {
		t.Errorf("%v %q", got.Groups, got.Said)
	}
}

func TestSslyzeOutputThatIsNotUnderstood(t *testing.T) {
	for name, data := range map[string]string{
		"not JSON":       "Traceback",
		"no server":      `{"sslyze_version":"7.0.1","server_scan_results":[]}`,
		"no version":     `{"server_scan_results":[{"scan_status":"ERROR_NO_CONNECTIVITY"}]}`,
		"unknown status": `{"sslyze_version":"7.0.1","server_scan_results":[{"scan_status":"LATER"}]}`,
		"not scheduled": `{"sslyze_version":"7.0.1","server_scan_results":[{"scan_status":"COMPLETED",` +
			`"scan_result":{"supported_groups":{"status":"NOT_SCHEDULED"}}}]}`,
	} {
		if _, _, err := fromSslyze([]byte(data), lab.Questions); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A scan command that failed is a tool that could not tell, not a no.
	answer, _, err := fromSslyze([]byte(`{"sslyze_version":"7.0.1","server_scan_results":[{"scan_status":`+
		`"COMPLETED","scan_result":{"supported_groups":{"status":"ERROR","error_reason":"BUG"}}}]}`), []string{"X25519"})
	if err != nil || answer.Groups["X25519"] != noAnswer {
		t.Errorf("%v %v", answer.Groups, err)
	}
}

func TestReadScan(t *testing.T) {
	result := probe.Result{
		Class: probe.ClassicalOnly, PreferredGroup: "secp521r1",
		Groups: []probe.GroupResult{
			{Name: "X25519MLKEM768", Status: probe.Refused},
			{Name: "X25519", Status: probe.Unknown},
			{Name: "secp256r1", Status: probe.Supported},
		},
	}
	got := fromScan(result, []string{"X25519MLKEM768", "X25519", "secp256r1", "secp521r1"})
	want := map[string]string{"X25519MLKEM768": no, "X25519": noAnswer, "secp256r1": yes, "secp521r1": yes}
	if !maps.Equal(got.Groups, want) || got.Class != "classical-only" {
		t.Errorf("%v %s", got.Groups, got.Class)
	}
	result.Class, result.PreferredGroup = probe.Inconclusive, ""
	got = fromScan(result, []string{"secp521r1"})
	if got.Groups["secp521r1"] != notReported || got.Class != noAnswer {
		t.Errorf("%v %s", got.Groups, got.Class)
	}
}

func TestScoring(t *testing.T) {
	for _, test := range []struct {
		answer, truth string
		want          Verdict
	}{
		{yes, yes, Correct}, {no, no, Correct}, {yes, no, Wrong}, {no, yes, Wrong},
		{noAnswer, yes, Abstained}, {noAnswer, no, Abstained},
		{notReported, yes, NotReported}, {notReported, no, NotReported},
		// A server with no class: any class is wrong.
		{"classical-only", "", Wrong}, {noAnswer, "", Abstained},
	} {
		if got := judge(test.answer, test.truth); got != test.want {
			t.Errorf("%q against %q: %d, want %d", test.answer, test.truth, got, test.want)
		}
	}
	scenarios := []Measured{
		{Name: "a", Working: true, Truth: map[string]string{"X25519": yes, "secp256r1": no},
			QuantaLens: Answer{Groups: map[string]string{"X25519": yes, "secp256r1": yes}}},
		{Name: "b", Truth: map[string]string{"X25519": no},
			QuantaLens: Answer{Groups: map[string]string{"X25519": noAnswer}}},
	}
	quantalens := tools[0].answer
	if got := countGroups(scenarios, quantalens, "", nil); got != (Count{1, 1, 1, 0}) {
		t.Errorf("all: %v", got)
	}
	if got := countGroups(scenarios, quantalens, "X25519", nil); got != (Count{1, 0, 1, 0}) {
		t.Errorf("one group: %v", got)
	}
	working := func(m Measured) bool { return m.Working }
	if got := countGroups(scenarios, quantalens, "", working); got != (Count{1, 1, 0, 0}) {
		t.Errorf("working: %v", got)
	}
}

// Every number in the report comes from the committed results, and the results
// were measured with the labels that the lab has now.
func TestReportMatchesResults(t *testing.T) {
	data, err := os.ReadFile("../../" + resultsFile)
	if err != nil {
		t.Fatal(err)
	}
	var results Results
	if err := json.Unmarshal(data, &results); err != nil {
		t.Fatal(err)
	}
	report, err := os.ReadFile("../../" + reportFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := Report(results); got != string(report) {
		t.Error("docs/accuracy.md is not what the results give. Run make accuracy.")
	}
	scenarios := lab.Scenarios()
	if len(results.Scenarios) != len(scenarios) {
		t.Fatalf("%d scenarios measured, the lab has %d", len(results.Scenarios), len(scenarios))
	}
	for i, s := range scenarios {
		measured, want := results.Scenarios[i], labelled(s)
		if measured.Name != want.Name || measured.Class != want.Class || measured.Working != want.Working ||
			!maps.Equal(measured.Truth, want.Truth) {
			t.Errorf("%s: measured with other labels. Run make accuracy.", s.Name)
		}
	}
}

// The numbers and the demo output in the README are those of committed files.
func TestReadmeQuotesTheResults(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	readme, report := read("README.md"), read(reportFile)
	rows := 0
	for line := range strings.SplitSeq(readme, "\n") {
		for _, set := range []string{"| working |", "| broken and hostile |", "| all |"} {
			if strings.HasPrefix(line, set) {
				rows++
				if !strings.Contains(report, line+"\n") {
					t.Errorf("not in %s: %s", reportFile, line)
				}
			}
		}
	}
	if rows != 6 {
		t.Errorf("%d rows of the accuracy table in the README, want 6", rows)
	}
	_, block, found := strings.Cut(readme, "```text\n")
	block, _, closed := strings.Cut(block, "\n```")
	if !found || !closed || !strings.Contains(read("docs/results/demo.txt"), block) {
		t.Error("the demo output in the README is not that of docs/results/demo.txt")
	}
}
