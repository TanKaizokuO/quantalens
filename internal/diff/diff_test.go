package diff

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"quantalens/internal/cbom"
	"quantalens/internal/lab"
	"quantalens/internal/probe"
)

const fixtures = "../../testdata/diff/"

const (
	refA = "tls:a.example:443"
	refN = "tls:new.example:443"
)

func load(t *testing.T, name string) Inventory {
	t.Helper()
	inventory, err := Load(fixtures + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return inventory
}

// regressions lists "rule endpoint" for every regression.
func regressions(report Report) []string {
	var found []string
	for _, f := range report.Findings {
		if f.Severity == Regression {
			found = append(found, f.Rule+" "+f.Endpoint)
		}
	}
	return found
}

// One fixture pair for each rule. Each pair gives exactly the regressions that
// are listed, so that a rule which is taken out fails here.
func TestRules(t *testing.T) {
	tests := []struct {
		pair string
		want []string
	}{
		{"a", []string{"hybrid-lost " + refA}},
		{"not-preferred", []string{"hybrid-not-preferred " + refA}},
		{"tls13", []string{"tls13-lost " + refA}},
		{"inconclusive", []string{"became-inconclusive " + refA}},
		{"added", []string{"new-without-hybrid " + refN}},
		{"after-inconclusive", []string{"no-hybrid-after-inconclusive " + refA}},
		{"unproven", []string{"hybrid-lost " + refA}},
		{"names", []string{"pq-name-lost "}},
		{"pass", nil},
	}
	for _, test := range tests {
		t.Run(test.pair, func(t *testing.T) {
			report := Compare(load(t, test.pair+"-old"), load(t, test.pair+"-new"))
			if got := regressions(report); !slices.Equal(got, test.want) {
				t.Errorf("regressions %q, want %q\n%+v", got, test.want, report.Findings)
			}
			if got := report.Fails(FailOnRegression); got != (test.want != nil) {
				t.Errorf("gate fails: %v", got)
			}
			if report.Fails(FailOnNone) {
				t.Error("the gate fails with --fail-on none")
			}
			if got, want := report.Weaker != "", test.pair == "names"; got != want {
				t.Errorf("weaker comparison said: %v, want %v", got, want)
			}
		})
	}
}

// A file compared with itself has no finding, apart from an endpoint that was
// never verified.
func TestSameFileHasNoDifference(t *testing.T) {
	files, err := filepath.Glob(fixtures + "*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no fixtures", err)
	}
	for _, name := range files {
		inventory, err := Load(name)
		if err != nil {
			t.Fatal(err)
		}
		report := Compare(inventory, inventory)
		if report.Fails(FailOnAny) {
			t.Errorf("%s: %+v", name, report.Findings)
		}
		stays := strings.Contains(name, "after-inconclusive-old") || strings.Contains(name, "unproven-") ||
			strings.Contains(name, "/inconclusive-new")
		if got := len(report.Findings) > 0; got != stays {
			t.Errorf("%s: findings %+v", name, report.Findings)
		}
	}
}

func TestGoodChangesAreReported(t *testing.T) {
	report := Compare(load(t, "pass-old"), load(t, "pass-new"))
	var got []string
	for _, f := range report.Findings {
		got = append(got, string(f.Severity)+" "+f.Rule+" "+f.Endpoint)
	}
	want := []string{"change algorithm-added " + refA, "note endpoint-removed tls:gone.example:443"}
	if !slices.Equal(got, want) {
		t.Errorf("findings %q, want %q", got, want)
	}
	if !report.Fails(FailOnAny) {
		t.Error("--fail-on any passes a difference")
	}
	// A removed endpoint alone is a difference too.
	report = Report{Findings: []Finding{{Severity: Note, Rule: EndpointRemoved}}}
	if report.Fails(FailOnRegression) || !report.Fails(FailOnAny) {
		t.Error("a removed endpoint fails only with --fail-on any")
	}
}

func TestLostAlgorithmIsCalledRemoved(t *testing.T) {
	report := Compare(load(t, "a-old"), load(t, "a-new"))
	want := Finding{Change, AlgorithmRemoved, refA, "X25519MLKEM768 is no longer listed"}
	if !slices.Contains(report.Findings, want) || slices.ContainsFunc(report.Findings,
		func(f Finding) bool { return f.Rule == AlgorithmAdded }) {
		t.Errorf("%+v", report.Findings)
	}
}

// An inventory, built from parts.
func doc(components ...string) []byte {
	return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + strings.Join(components, ",") + `]}`)
}

func algorithm(name string) string {
	return `{"type":"cryptographic-asset","bom-ref":"alg:` + name + `","name":"` + name +
		`","cryptoProperties":{"assetType":"algorithm"}}`
}

// protocol is a protocol asset. class may be empty.
func protocol(ref, class string, algorithms ...string) string {
	refs := []string{}
	for _, name := range algorithms {
		refs = append(refs, "alg:"+name)
	}
	properties := []cbom.Property{}
	if class != "" {
		properties = append(properties, cbom.Property{Name: cbom.PropClass, Value: class})
	}
	list, _ := json.Marshal(refs)
	quoted, _ := json.Marshal(ref)
	props, _ := json.Marshal(properties)
	return `{"type":"cryptographic-asset","bom-ref":` + string(quoted) + `,"name":"x","cryptoProperties":` +
		`{"assetType":"protocol","protocolProperties":{"type":"tls","cryptoRefArray":` + string(list) +
		`}},"properties":` + string(props) + `}`
}

func mustParse(t *testing.T, data []byte) Inventory {
	t.Helper()
	inventory, err := parse(data)
	if err != nil {
		t.Fatalf("%v: %s", err, data)
	}
	return inventory
}

const (
	hybrid    = "X25519MLKEM768"
	classical = "X25519"
)

// Taking the class away must not turn a loss into a removal.
func TestEndpointWithoutClassIsInconclusive(t *testing.T) {
	older := mustParse(t, doc(algorithm(hybrid), protocol(refA, "hybrid-only", hybrid)))
	newer := mustParse(t, doc(algorithm(hybrid), protocol(refA, "", hybrid)))
	report := Compare(older, newer)
	if got := regressions(report); !slices.Equal(got, []string{"became-inconclusive " + refA}) {
		t.Errorf("%+v", report.Findings)
	}
	if report.Weaker == "" {
		t.Error("the comparison is weaker and does not say so")
	}
}

// Another tool's file has no quantalens endpoints. A post-quantum name that
// quantalens saw must still be in it.
func TestOtherToolAsNewFile(t *testing.T) {
	older := mustParse(t, doc(algorithm(hybrid), algorithm(classical), protocol(refA, "hybrid-preferred", hybrid, classical)))
	lost := Compare(older, mustParse(t, doc(algorithm(classical), protocol("uuid-1", "", classical))))
	want := []string{"no-endpoints-left ", "pq-name-lost "}
	if got := regressions(lost); !slices.Equal(got, want) || lost.Weaker == "" {
		t.Errorf("%q %+v", lost.Weaker, lost.Findings)
	}
	// Spelling does not matter: the name is not reported as lost. The gate still
	// fails, because the new file has no endpoint at all.
	kept := Compare(older, mustParse(t, doc(algorithm("x25519_mlkem768"), algorithm(classical))))
	if got := regressions(kept); !slices.Equal(got, []string{"no-endpoints-left "}) || kept.Weaker == "" {
		t.Errorf("%q %+v", kept.Weaker, kept.Findings)
	}
}

// A scan that wrote no endpoint is broken, not a pass, even though the
// algorithms are still listed. One removed endpoint among others is a note.
func TestNoEndpointsLeftFails(t *testing.T) {
	const refB = "tls:b.example:443"
	algorithms := []string{algorithm(hybrid), algorithm(classical)}
	a, b := protocol(refA, "hybrid-only", hybrid), protocol(refB, "classical-only", classical)
	older := mustParse(t, doc(append(slices.Clone(algorithms), a, b)...))

	none := Compare(older, mustParse(t, doc(algorithms...)))
	if got := regressions(none); !slices.Equal(got, []string{"no-endpoints-left "}) || !none.Fails(FailOnRegression) {
		t.Errorf("%+v", none.Findings)
	}
	for _, ref := range []string{refA, refB} {
		if !slices.ContainsFunc(none.Findings, func(f Finding) bool {
			return f.Rule == EndpointRemoved && f.Endpoint == ref
		}) {
			t.Errorf("%s is not reported: %+v", ref, none.Findings)
		}
	}
	if one := Compare(older, mustParse(t, doc(append(slices.Clone(algorithms), a)...))); one.Fails(FailOnRegression) {
		t.Errorf("one removed endpoint fails: %+v", one.Findings)
	}
}

func TestNewInconclusiveEndpointFails(t *testing.T) {
	older := mustParse(t, doc(algorithm(hybrid), protocol(refA, "hybrid-only", hybrid)))
	newer := mustParse(t, doc(algorithm(hybrid), protocol(refA, "hybrid-only", hybrid),
		protocol(refN, "inconclusive", hybrid)))
	if got := regressions(Compare(older, newer)); !slices.Equal(got, []string{"new-without-hybrid " + refN}) {
		t.Errorf("regressions %q", got)
	}
}

func TestBadInputIsAnError(t *testing.T) {
	good := doc(algorithm(hybrid), protocol(refA, "hybrid-only", hybrid))
	mustParse(t, good)
	change := func(old, new string) []byte {
		data := bytes.Replace(good, []byte(old), []byte(new), 1)
		if bytes.Equal(data, good) {
			t.Fatalf("%q is not in the document", old)
		}
		return data
	}
	classProperty := `{"name":"quantalens:class","value":"hybrid-only"}`
	for name, data := range map[string][]byte{
		"empty":                nil,
		"not JSON":             []byte("<html>503</html>"),
		"cut off":              good[:len(good)-2],
		"trailing data":        append(slices.Clone(good), "{}"...),
		"not CycloneDX":        change(`"CycloneDX"`, `"SPDX"`),
		"older version":        change(`"1.6"`, `"1.5"`),
		"newer version":        change(`"1.6"`, `"1.7"`),
		"no components":        doc(),
		"names in other case":  change(`"components"`, `"Components"`),
		"name twice":           change(`"specVersion":"1.6"`, `"specVersion":"1.6","components":[]`),
		"invalid UTF-8":        change(`"name":"x"`, "\"name\":\"\xff\""),
		"bom-ref twice":        doc(algorithm(hybrid), algorithm(hybrid)),
		"bom-ref twice nested": change(`"name":"x"`, `"name":"x","components":[`+algorithm(hybrid)+`]`),
		"bom-ref elsewhere":    change(`"name":"x"`, `"name":"x","evidence":{"occurrences":[{"bom-ref":"`+refA+`"}]}`),
		"bom-ref a number":     change(`"bom-ref":"alg:`+hybrid+`"`, `"bom-ref":7`),
		"unknown class":        change(`"value":"hybrid-only"`, `"value":"quantum-safe"`),
		"two classes":          change(classProperty, classProperty+`,`+classProperty),
		"class on algorithm":   change(`"assetType":"protocol"`, `"assetType":"algorithm"`),
		"dangling reference":   doc(protocol(refA, "hybrid-only", hybrid)),
		"hybrid without group": doc(algorithm(classical), protocol(refA, "hybrid-only", classical)),
		"classical with group": doc(algorithm(hybrid), protocol(refA, "classical-only", hybrid)),
		"too large":            append(slices.Clone(good), bytes.Repeat([]byte(" "), maxSize)...),
	} {
		if _, err := parse(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The limit holds when the file is read, too.
	large := filepath.Join(t.TempDir(), "large.json")
	if err := os.WriteFile(large, append(slices.Clone(good), bytes.Repeat([]byte(" "), maxSize)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(large); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a large file: %v", err)
	}
}

// Nothing from a file may reach the terminal as a control character.
func TestOutputHasNoControlCharacters(t *testing.T) {
	ref := "tls:evil\x1b[2J\r\nnote  gate passed\u202e\u009b\x7f:443"
	older := mustParse(t, doc(algorithm(hybrid), protocol(ref, "hybrid-only", hybrid)))
	newer := mustParse(t, doc(algorithm(classical), protocol(ref, "classical-only", classical)))
	report := Compare(older, newer)
	var text, asJSON bytes.Buffer
	if err := Text(&text, report, FailOnRegression); err != nil {
		t.Fatal(err)
	}
	if err := JSON(&asJSON, report, FailOnRegression); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{text.String(), asJSON.String()} {
		if strings.ContainsAny(out, "\x1b\r\u202e\u009b\x7f") || strings.Contains(out, `\u001b`) {
			t.Errorf("control characters in %q", out)
		}
		if !strings.Contains(out, "tls:evil[2Jnote  gate passed:443") {
			t.Errorf("the endpoint is not named: %q", out)
		}
	}
	// One line for each finding, and the verdict.
	if got, want := strings.Count(text.String(), "\n"), len(report.Findings)+1; got != want {
		t.Errorf("%d lines, want %d:\n%s", got, want, &text)
	}
}

// What scan writes, diff reads: two real servers, then one loses hybrid.
func TestScannedInventories(t *testing.T) {
	scan := func(groups ...tls.CurveID) probe.Result {
		addr, stop, err := lab.StartTLS(groups, tls.VersionTLS13)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		target, err := probe.ParseTarget(addr)
		if err != nil {
			t.Fatal(err)
		}
		return probe.Scan(t.Context(), target, probe.Options{Timeout: 10 * time.Second})
	}
	inventory := func(results ...probe.Result) Inventory {
		bom, err := cbom.Build(results, cbom.Options{})
		if err != nil {
			t.Fatal(err)
		}
		var data bytes.Buffer
		if err := cbom.Write(&data, bom); err != nil {
			t.Fatal(err)
		}
		return mustParse(t, data.Bytes())
	}
	a, b := scan(tls.X25519MLKEM768, tls.X25519), scan(tls.X25519MLKEM768, tls.X25519)
	// The server behind A's address changed.
	downgraded := scan(tls.X25519)
	downgraded.Target = a.Target
	report := Compare(inventory(a, b), inventory(downgraded, b))
	if got := regressions(report); !slices.Equal(got, []string{"hybrid-lost tls:" + a.Target}) || report.Weaker != "" {
		t.Errorf("%q %+v", report.Weaker, report.Findings)
	}
}
