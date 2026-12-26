package cbom_test

import (
	"bytes"
	"crypto/tls"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"quantalens/internal/cbom"
	"quantalens/internal/lab"
	"quantalens/internal/probe"
)

var update = flag.Bool("update", false, "rewrite the golden file")

const (
	testdata = "../../testdata/"
	golden   = testdata + "golden.cdx.json"
)

// noNetwork refuses every schema that was not added by hand, so validation can
// never fetch a reference.
type noNetwork struct{}

func (noNetwork) Load(url string) (any, error) {
	return nil, errors.New("schema is not vendored: " + url)
}

func schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(noNetwork{})
	compiler.AssertFormat()
	for _, name := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		file, err := os.Open(testdata + name)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		document, err := jsonschema.UnmarshalJSON(file)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := compiler.AddResource("http://cyclonedx.org/schema/"+name, document); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	compiled, err := compiler.Compile("http://cyclonedx.org/schema/bom-1.6.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

func parse(t *testing.T, data []byte) map[string]any {
	t.Helper()
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return document.(map[string]any)
}

func group(name string, hybrid bool, status probe.Status) probe.GroupResult {
	return probe.GroupResult{Name: name, Hybrid: hybrid, Status: status}
}

// fixed has one result of each kind that changes the output: hybrid, a
// disagreement, nothing known, TLS 1.2 and secp521r1.
func fixed() []probe.Result {
	ecdsa := probe.Confirm{Completed: true, Version: "TLS 1.3", CertSignature: "ECDSA-SHA256"}
	return []probe.Result{
		{
			Target: "web.example:443", Class: probe.HybridPreferred, PreferredGroup: "X25519MLKEM768",
			Groups: []probe.GroupResult{
				group("X25519MLKEM768", true, probe.Supported), group("X25519", false, probe.Supported),
				group("secp256r1", false, probe.Refused),
			},
			Confirm: ecdsa,
		},
		{
			Target: "stub.example:443", Class: probe.Inconclusive, Conflict: true,
			Reason: "the probes found X25519MLKEM768, but a normal handshake failed: <eof>",
			Groups: []probe.GroupResult{
				group("X25519MLKEM768", true, probe.Supported), group("X25519", false, probe.Unknown),
			},
		},
		{
			Target: "[::1]:8443", Class: probe.Inconclusive, Reason: "X25519MLKEM768: timeout",
			Groups: []probe.GroupResult{group("X25519MLKEM768", true, probe.Unknown)},
		},
		{
			Target: "old.example:443", Class: probe.NoTLS13,
			Confirm: probe.Confirm{Completed: true, Version: "TLS 1.2", CertSignature: "SHA256-RSA"},
		},
		{Target: "p521.example:443", Class: probe.ClassicalOnly, PreferredGroup: "secp521r1", Confirm: ecdsa},
	}
}

func emit(t *testing.T, results []probe.Result, options cbom.Options) []byte {
	t.Helper()
	bom, err := cbom.Build(results, options)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cbom.Write(&out, bom); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

var options = cbom.Options{ToolVersion: "0.1.0-dev", Notice: "Experimental. Not audited. Not for production use."}

func TestGolden(t *testing.T) {
	got := emit(t, fixed(), options)
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s:\n%s", golden, got)
	}
	if err := schema(t).Validate(parse(t, want)); err != nil {
		t.Error(err)
	}
}

// The schema check must notice a missing field, or it checks nothing.
func TestSchemaRefusesAMissingRequiredField(t *testing.T) {
	data, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	compiled := schema(t)
	object := func(v any, key string) map[string]any { return v.(map[string]any)[key].(map[string]any) }
	// first returns the first component with this asset type.
	first := func(document map[string]any, assetType string) map[string]any {
		for _, c := range document["components"].([]any) {
			if object(c, "cryptoProperties")["assetType"] == assetType {
				return c.(map[string]any)
			}
		}
		t.Fatalf("no %s asset in the golden file", assetType)
		return nil
	}
	remove := func(from map[string]any, key string) {
		if _, ok := from[key]; !ok {
			t.Fatalf("the golden file has no %q to remove", key)
		}
		delete(from, key)
	}
	for name, spoil := range map[string]func(map[string]any){
		"bomFormat":   func(d map[string]any) { remove(d, "bomFormat") },
		"specVersion": func(d map[string]any) { remove(d, "specVersion") },
		"name":        func(d map[string]any) { remove(first(d, "protocol"), "name") },
		"type":        func(d map[string]any) { remove(first(d, "algorithm"), "type") },
		"assetType": func(d map[string]any) {
			remove(object(first(d, "protocol"), "cryptoProperties"), "assetType")
		},
		"location": func(d map[string]any) {
			occurrences := object(first(d, "protocol"), "evidence")["occurrences"].([]any)
			remove(occurrences[0].(map[string]any), "location")
		},
	} {
		document := parse(t, data)
		spoil(document)
		if compiled.Validate(document) == nil {
			t.Errorf("the schema accepts the golden file without %s", name)
		}
	}
}

func TestTimestampOnlyWhenAsked(t *testing.T) {
	with := options
	with.Timestamp = time.Date(2026, 12, 26, 14, 0, 0, 0, time.FixedZone("IST", 5*3600+1800))
	data := emit(t, fixed(), with)
	if !bytes.Contains(data, []byte(`"timestamp": "2026-12-26T08:30:00Z"`)) {
		t.Errorf("no timestamp:\n%s", data)
	}
	if err := schema(t).Validate(parse(t, data)); err != nil {
		t.Error(err)
	}
	if bytes.Contains(emit(t, fixed(), options), []byte("timestamp")) {
		t.Error("a timestamp that nobody asked for")
	}
}

func TestOrderOfResultsDoesNotMatter(t *testing.T) {
	reversed := fixed()
	slices.Reverse(reversed)
	if !bytes.Equal(emit(t, fixed(), options), emit(t, reversed, options)) {
		t.Error("the output depends on the order of the results")
	}
}

func TestSameTargetTwiceIsRefused(t *testing.T) {
	results := append(fixed(), fixed()[0])
	if _, err := cbom.Build(results, options); err == nil {
		t.Error("two assets would have the same bom-ref")
	}
}

// Two scans of the same servers give the same bytes, and they are valid.
func TestScansAreReproducible(t *testing.T) {
	var targets []probe.Target
	add := func(addr string, stop func(), err error) {
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		target, err := probe.ParseTarget(addr)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, target)
	}
	add(lab.StartTLS([]tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS13))
	add(lab.StartTLS([]tls.CurveID{tls.X25519}, tls.VersionTLS12))
	add(lab.StartStub(lab.Choose(tls.X25519MLKEM768)))
	run := func() []byte {
		results := probe.ScanAll(t.Context(), targets, probe.Options{Timeout: 10 * time.Second, Concurrency: 3})
		return emit(t, results, options)
	}
	first, second := run(), run()
	if !bytes.Equal(first, second) {
		t.Errorf("two scans differ:\n%s\n%s", first, second)
	}
	// Equal bytes mean little if no server was reached.
	for _, want := range []probe.Class{probe.HybridPreferred, probe.NoTLS13, probe.Inconclusive} {
		if !bytes.Contains(first, []byte(`"value": "`+string(want)+`"`)) {
			t.Errorf("no endpoint is %s:\n%s", want, first)
		}
	}
	if err := schema(t).Validate(parse(t, first)); err != nil {
		t.Error(err)
	}
}

// The fixtures of the diff are meant to be real CycloneDX.
func TestDiffFixturesAreValid(t *testing.T) {
	files, err := filepath.Glob(testdata + "diff/*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no fixtures", err)
	}
	compiled := schema(t)
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := compiled.Validate(parse(t, data)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
