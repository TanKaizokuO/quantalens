package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"quantalens/internal/lab"
	"quantalens/internal/probe"
)

// Answers to the question whether a server completes a key exchange with a
// group. For the class, the answer is the class itself or noAnswer.
const (
	yes = "yes"
	no  = "no"
	// noAnswer: the tool looked and could not tell, for this server.
	noAnswer = "no answer"
	// notReported: the tool does not answer this question.
	notReported = "not reported"
)

// Results is what one run measured. It is the file in docs/results, and the
// report is made from it alone.
type Results struct {
	Date       string     `json:"date"`
	Platform   string     `json:"platform"`
	QuantaLens Tool       `json:"quantalens"`
	Sslyze     Tool       `json:"sslyze"`
	Scenarios  []Measured `json:"scenarios"`
}

// Tool is what was run.
type Tool struct {
	Version string `json:"version"`
	With    string `json:"with"`
	Command string `json:"command"`
}

// Measured is one scenario: the labels and what each tool answered.
type Measured struct {
	Name    string `json:"name"`
	Server  string `json:"server"`
	Working bool   `json:"working"`
	// Truth has one entry for each group that was asked about.
	Truth      map[string]string `json:"truth"`
	Class      string            `json:"class,omitempty"`
	QuantaLens Answer            `json:"quantalens"`
	Sslyze     Answer            `json:"sslyze"`
}

// Answer is what one tool said about one server.
type Answer struct {
	Groups map[string]string `json:"groups"`
	Class  string            `json:"class"`
	// Said is what the tool gave as its reason, in its own words.
	Said string `json:"said,omitempty"`
	// Lists are sslyze's four group lists, as it wrote them.
	Lists *SslyzeLists `json:"lists,omitempty"`
}

func labelled(s lab.Scenario) Measured {
	truth := map[string]string{}
	for _, group := range s.Asked() {
		truth[group] = no
		if slices.Contains(s.Completes, group) {
			truth[group] = yes
		}
	}
	return Measured{Name: s.Name, Server: s.Server, Working: s.Working, Truth: truth, Class: s.Class}
}

// fromScan turns a QuantaLens result into answers.
func fromScan(result probe.Result, asked []string) Answer {
	answer := Answer{Groups: map[string]string{}, Class: string(result.Class), Said: result.Reason}
	if result.Class == probe.Inconclusive {
		answer.Class = noAnswer
	}
	status := map[string]probe.Status{}
	for _, g := range result.Groups {
		status[g.Name] = g.Status
	}
	for _, group := range asked {
		switch status[group] {
		case probe.Supported:
			answer.Groups[group] = yes
		case probe.Refused:
			answer.Groups[group] = no
		case probe.Unknown:
			answer.Groups[group] = noAnswer
		default:
			// A group that is not probed. A scan names one only when a normal
			// handshake used it.
			answer.Groups[group] = notReported
			if result.PreferredGroup == group {
				answer.Groups[group] = yes
			}
		}
	}
	return answer
}

// SslyzeLists are the lists of sslyze's supported_groups result. A list is
// null when sslyze wrote null: no ECDH at all, or no TLS 1.3.
type SslyzeLists struct {
	SupportedCurves []string `json:"supported_elliptic_curve_groups"`
	RejectedCurves  []string `json:"rejected_elliptic_curve_groups"`
	SupportedPQ     []string `json:"supported_post_quantum_groups"`
	RejectedPQ      []string `json:"rejected_post_quantum_groups"`
}

type sslyzeOutput struct {
	Version string `json:"sslyze_version"`
	Servers []struct {
		ScanStatus string  `json:"scan_status"`
		Trace      *string `json:"connectivity_error_trace"`
		ScanResult *struct {
			Groups struct {
				Status string       `json:"status"`
				Reason *string      `json:"error_reason"`
				Result *SslyzeLists `json:"result"`
			} `json:"supported_groups"`
		} `json:"scan_result"`
	} `json:"server_scan_results"`
}

// sslyzeName is sslyze's spelling of a group.
func sslyzeName(group string) string {
	if group == "X25519" {
		return "x25519"
	}
	return group
}

// fromSslyze turns the JSON file of a sslyze run into answers, and returns the
// version that wrote it. sslyze says nothing about preference or class.
func fromSslyze(data []byte, asked []string) (Answer, string, error) {
	var out sslyzeOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return Answer{}, "", fmt.Errorf("sslyze results: %w", err)
	}
	if out.Version == "" || len(out.Servers) != 1 {
		return Answer{}, "", errors.New("sslyze results: need a version and one server")
	}
	server := out.Servers[0]
	answer := Answer{Groups: map[string]string{}, Class: notReported}
	all := func(value, said string) (Answer, string, error) {
		for _, group := range asked {
			answer.Groups[group] = value
		}
		answer.Said = said
		return answer, out.Version, nil
	}
	switch {
	case server.ScanStatus == "ERROR_NO_CONNECTIVITY":
		return all(noAnswer, "no connectivity"+lastLine(server.Trace))
	case server.ScanStatus != "COMPLETED" || server.ScanResult == nil:
		return Answer{}, "", fmt.Errorf("sslyze results: scan status %q", server.ScanStatus)
	}
	groups := server.ScanResult.Groups
	switch {
	case groups.Status == "ERROR":
		return all(noAnswer, "scan command failed"+lastLine(groups.Reason))
	case groups.Status != "COMPLETED" || groups.Result == nil:
		return Answer{}, "", fmt.Errorf("sslyze results: supported_groups status %q", groups.Status)
	}
	answer.Lists = groups.Result
	for _, group := range asked {
		supported, rejected := groups.Result.SupportedCurves, groups.Result.RejectedCurves
		if strings.Contains(group, "MLKEM") {
			supported, rejected = groups.Result.SupportedPQ, groups.Result.RejectedPQ
		}
		name := sslyzeName(group)
		switch {
		// sslyze writes null and reports that there is no such key exchange.
		case supported == nil, slices.Contains(rejected, name):
			answer.Groups[group] = no
		case slices.Contains(supported, name):
			answer.Groups[group] = yes
		default:
			answer.Groups[group] = notReported
		}
	}
	return answer, out.Version, nil
}

// lastLine is the last line of a text from sslyze, short, after a colon. The
// lines before it hold paths of this machine.
func lastLine(text *string) string {
	if text == nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(*text), "\n")
	line := strings.TrimSpace(lines[len(lines)-1])
	if line == "" || strings.Contains(line, "/home/") || strings.Contains(line, "File \"") {
		return ""
	}
	if len(line) > 160 {
		line = strings.ToValidUTF8(line[:160], "") + "..."
	}
	return ": " + line
}

// Verdict is how an answer compares with the label.
type Verdict int

const (
	Correct Verdict = iota
	Wrong
	Abstained
	NotReported
)

func judge(answer, truth string) Verdict {
	switch answer {
	case notReported:
		return NotReported
	case noAnswer:
		return Abstained
	case truth:
		return Correct
	}
	return Wrong
}

// Count is the number of answers with each verdict.
type Count [4]int

func (c *Count) add(v Verdict) { c[v]++ }

// countGroups counts the group questions of one tool over the scenarios that
// keep wants. group may be empty for all groups.
func countGroups(scenarios []Measured, tool func(Measured) Answer, group string, keep func(Measured) bool) Count {
	var count Count
	for _, s := range scenarios {
		if keep != nil && !keep(s) {
			continue
		}
		for _, g := range lab.Questions {
			truth, asked := s.Truth[g]
			if asked && (group == "" || g == group) {
				count.add(judge(tool(s).Groups[g], truth))
			}
		}
	}
	return count
}
