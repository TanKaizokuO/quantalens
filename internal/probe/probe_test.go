package probe_test

import (
	"context"
	"crypto/tls"
	"slices"
	"strings"
	"testing"
	"time"

	"quantalens/internal/lab"
	"quantalens/internal/probe"
)

// start returns a function that takes a lab constructor's three results.
func start(t *testing.T) func(addr string, stop func(), err error) string {
	return func(addr string, stop func(), err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		return addr
	}
}

func scan(t *testing.T, addr string, timeout time.Duration) probe.Result {
	t.Helper()
	target, err := probe.ParseTarget(addr)
	if err != nil {
		t.Fatal(err)
	}
	return probe.Scan(t.Context(), target, probe.Options{Timeout: timeout})
}

func supported(result probe.Result) []string {
	var names []string
	for _, g := range result.Groups {
		if g.Status == probe.Supported {
			names = append(names, g.Name)
		}
	}
	return names
}

const patient = 10 * time.Second

// One real crypto/tls server for each class, and a hostile stub for the last.
func TestClassify(t *testing.T) {
	tests := []struct {
		class     probe.Class
		server    func(t *testing.T) string
		preferred string
		supported []string
		group     string // of the normal handshake
	}{
		{
			probe.HybridPreferred,
			func(t *testing.T) string {
				return start(t)(lab.StartTLS([]tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS13))
			},
			"X25519MLKEM768", []string{"X25519MLKEM768", "X25519"}, "X25519MLKEM768",
		},
		{
			probe.HybridNotPreferred,
			func(t *testing.T) string {
				return start(t)(lab.StartTLSOrdered([]tls.CurveID{tls.X25519, tls.X25519MLKEM768}, tls.VersionTLS13))
			},
			"X25519", []string{"X25519MLKEM768", "X25519"}, "X25519",
		},
		{
			probe.HybridOnly,
			func(t *testing.T) string {
				return start(t)(lab.StartTLS([]tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13))
			},
			"X25519MLKEM768", []string{"X25519MLKEM768"}, "X25519MLKEM768",
		},
		{
			probe.ClassicalOnly,
			func(t *testing.T) string {
				return start(t)(lab.StartTLS([]tls.CurveID{tls.X25519, tls.CurveP256}, tls.VersionTLS13))
			},
			"X25519", []string{"X25519", "secp256r1"}, "X25519",
		},
		{
			probe.NoTLS13,
			func(t *testing.T) string {
				return start(t)(lab.StartTLS([]tls.CurveID{tls.X25519}, tls.VersionTLS12))
			},
			"", nil, "X25519",
		},
		{
			probe.Inconclusive,
			func(t *testing.T) string { return start(t)(lab.StartStub(lab.Garbage())) },
			"", nil, "",
		},
	}
	for _, test := range tests {
		t.Run(string(test.class), func(t *testing.T) {
			result := scan(t, test.server(t), patient)
			t.Logf("class %s, preferred %q, supported %v, reason %q",
				result.Class, result.PreferredGroup, supported(result), result.Reason)
			if result.Class != test.class || result.PreferredGroup != test.preferred || result.Conflict {
				t.Errorf("got class %s, preferred %q, conflict %v (%s); want %s, %q",
					result.Class, result.PreferredGroup, result.Conflict, result.Reason, test.class, test.preferred)
			}
			if got := supported(result); !slices.Equal(got, test.supported) {
				t.Errorf("supported %v, want %v", got, test.supported)
			}
			if result.Confirm.Group != test.group {
				t.Errorf("normal handshake used %q, want %q", result.Confirm.Group, test.group)
			}
			if test.class != probe.Inconclusive && result.Confirm.CertSignature != "ECDSA-SHA256" {
				t.Errorf("certificate signature %q, want ECDSA-SHA256", result.Confirm.CertSignature)
			}
		})
	}
}

func TestScanFindsEveryGroup(t *testing.T) {
	all := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		tls.X25519, tls.CurveP256, tls.CurveP384}
	result := scan(t, start(t)(lab.StartTLS(all, tls.VersionTLS13)), patient)
	want := []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "secp256r1", "secp384r1"}
	if got := supported(result); !slices.Equal(got, want) {
		t.Errorf("supported %v, want %v", got, want)
	}
	if result.Class != probe.HybridPreferred || !strings.HasPrefix(result.Address, "127.0.0.1:") {
		t.Errorf("class %s at %q", result.Class, result.Address)
	}
}

// The preferred group has no share in the preference hello, so the server asks
// for it with a HelloRetryRequest. Its own connection is the proof.
func TestPreferenceThroughHelloRetryRequest(t *testing.T) {
	addr := start(t)(lab.StartTLS([]tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519}, tls.VersionTLS13))
	result := scan(t, addr, patient)
	if result.Class != probe.HybridPreferred || result.PreferredGroup != "SecP384r1MLKEM1024" || !result.Preference.Retry {
		t.Errorf("class %s, preferred %q, retry %v (%s)",
			result.Class, result.PreferredGroup, result.Preference.Retry, result.Reason)
	}
}

func TestOnlySecp521r1IsClassical(t *testing.T) {
	result := scan(t, start(t)(lab.StartTLS([]tls.CurveID{tls.CurveP521}, tls.VersionTLS13)), patient)
	if result.Class != probe.ClassicalOnly || result.PreferredGroup != "secp521r1" || len(supported(result)) != 0 {
		t.Errorf("class %s, preferred %q, supported %v (%s)",
			result.Class, result.PreferredGroup, supported(result), result.Reason)
	}
}

// Stubs that answer every connection alike. None of them may be classed as
// hybrid, or as classical-only.
func TestHostileServers(t *testing.T) {
	tests := []struct {
		name      string
		script    lab.Script
		supported []string
		conflict  bool
	}{
		// The ServerHello is all the raw probe needs, so the group counts, but
		// no handshake can finish: that is a disagreement.
		{"valid share, no handshake", lab.Choose(tls.X25519MLKEM768), []string{"X25519MLKEM768"}, true},
		{"wrong length share", lab.WrongLength(tls.X25519MLKEM768), nil, false},
		{"retry then close", lab.Retry(tls.X25519MLKEM768), nil, false},
		{"handshake_failure", lab.Alert(40), nil, false},
		{"internal_error", lab.Alert(80), nil, false},
		{"garbage", lab.Garbage(), nil, false},
		{"hang", lab.Hang(), nil, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			timeout := patient
			if test.name == "hang" {
				timeout = 300 * time.Millisecond
			}
			result := scan(t, start(t)(lab.StartStub(test.script)), timeout)
			if result.Class != probe.Inconclusive || result.Conflict != test.conflict || result.Reason == "" {
				t.Errorf("class %s, conflict %v, reason %q", result.Class, result.Conflict, result.Reason)
			}
			if got := supported(result); !slices.Equal(got, test.supported) {
				t.Errorf("supported %v, want %v", got, test.supported)
			}
		})
	}
}

// A real classical server behind a front that spoils only the hybrid probes.
// Everything else says classical, and it still may not be classical-only.
func TestSpoiledHybridProbesAreNotClassicalOnly(t *testing.T) {
	hybrids := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	for name, script := range map[string]lab.Script{
		"timeout":        lab.Hang(),
		"garbage":        lab.Garbage(),
		"retry":          lab.Retry(tls.X25519MLKEM768),
		"internal_error": lab.Alert(80),
		"wrong length":   lab.WrongLength(tls.X25519MLKEM768),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backend := start(t)(lab.StartTLS([]tls.CurveID{tls.X25519}, tls.VersionTLS13))
			front := start(t)(lab.StartFault(backend, hybrids, script))
			result := scan(t, front, time.Second)
			if result.Class != probe.Inconclusive {
				t.Errorf("class %s (%s), want inconclusive", result.Class, result.Reason)
			}
			if got := supported(result); !slices.Equal(got, []string{"X25519"}) || !result.Confirm.Completed {
				t.Errorf("supported %v, handshake completed %v: the front does not forward", got, result.Confirm.Completed)
			}
		})
	}
}

func TestScanAllKeepsOrder(t *testing.T) {
	var targets []probe.Target
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.X25519MLKEM768} {
		target, err := probe.ParseTarget(start(t)(lab.StartTLS([]tls.CurveID{group}, tls.VersionTLS13)))
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, target)
	}
	results := probe.ScanAll(t.Context(), targets, probe.Options{Timeout: patient, Concurrency: 2})
	want := []probe.Class{probe.HybridOnly, probe.ClassicalOnly, probe.HybridOnly}
	for i, result := range results {
		if result.Target != targets[i].String() || result.Class != want[i] {
			t.Errorf("result %d: %s %s, want %s %s", i, result.Target, result.Class, targets[i], want[i])
		}
	}
}

func TestParseTarget(t *testing.T) {
	for _, good := range []string{"127.0.0.1:443", "[::1]:8443", "lab.example:1"} {
		if target, err := probe.ParseTarget(good); err != nil || target.String() != good {
			t.Errorf("%q: %v, %v", good, target, err)
		}
	}
	for _, bad := range []string{"", "127.0.0.1", "::1:443", ":443", "host:0", "host:65536", "host:https",
		"a b:443", "http://host:443", "host\x1b:443"} {
		if _, err := probe.ParseTarget(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A connection that the scan itself ends, because its time is up or the scan is
// cancelled, says so. Without that the text depended on which of two timers
// came first, and equal scans of a silent server did not read the same.
func TestEndedScanSaysWhy(t *testing.T) {
	addr := start(t)(lab.StartStub(lab.Hang()))
	target, err := probe.ParseTarget(addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	time.AfterFunc(200*time.Millisecond, cancel)
	result := probe.Scan(ctx, target, probe.Options{Timeout: time.Minute})
	if got := result.Groups[0].Detail; got != "cancelled" {
		t.Errorf("cancelled scan: %q", got)
	}
	for range 3 {
		for _, group := range scan(t, addr, 100*time.Millisecond).Groups {
			if group.Detail != "timeout" {
				t.Errorf("%s: %q, want timeout", group.Name, group.Detail)
			}
		}
	}
}
