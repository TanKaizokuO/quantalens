package lab

import (
	"crypto/tls"
	"slices"
)

// The labels of the accuracy table. They follow from how each server is built
// and were written down before any scanner ran against these servers. A label
// is changed only when it is wrong about the server, and the build log says so.

// Questions are the groups that a tool is asked about, one question each: does
// the server complete a TLS 1.3 key exchange with this group?
var Questions = []string{
	"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
	"X25519", "secp256r1", "secp384r1", "secp521r1",
}

// Scenario is one lab server and the truth about it.
type Scenario struct {
	Name   string
	Server string // what it is, for the report
	// Working is set when the server can complete a handshake at all.
	Working bool
	// Completes lists the groups with which it completes a TLS 1.3 key
	// exchange, offered alone or among others.
	Completes []string
	// NotAsked lists groups that are no fair question for this server.
	NotAsked []string
	// Class is the right class, in QuantaLens's words. It is empty for a server
	// that is none of them, because it is no working TLS server.
	Class string
	// Start starts the server on 127.0.0.1.
	Start func() (addr string, stop func(), err error)
}

// Asked returns the group questions for this scenario.
func (s Scenario) Asked() []string {
	return slices.DeleteFunc(slices.Clone(Questions), func(g string) bool {
		return slices.Contains(s.NotAsked, g)
	})
}

// Scenarios returns every scenario of the accuracy table.
func Scenarios() []Scenario {
	real := func(maxVersion uint16, groups ...tls.CurveID) func() (string, func(), error) {
		return func() (string, func(), error) { return StartTLS(groups, maxVersion) }
	}
	stub := func(script Script) func() (string, func(), error) {
		return func() (string, func(), error) { return StartStub(script) }
	}
	// A real hybrid server behind a front that spoils the connections which
	// offer X25519MLKEM768 and nothing else.
	faulty := func(script Script) func() (string, func(), error) {
		return func() (string, func(), error) {
			backend, stopBackend, err := StartTLS([]tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS13)
			if err != nil {
				return "", nil, err
			}
			front, stopFront, err := StartFault(backend, []tls.CurveID{tls.X25519MLKEM768}, script)
			if err != nil {
				stopBackend()
				return "", nil, err
			}
			return front, func() { stopFront(); stopBackend() }, nil
		}
	}
	const tls13 = tls.VersionTLS13
	return []Scenario{
		{
			Name: "hybrid-and-classical", Server: "crypto/tls with X25519MLKEM768, X25519, secp256r1",
			Working: true, Completes: []string{"X25519MLKEM768", "X25519", "secp256r1"}, Class: "hybrid-preferred",
			Start: real(tls13, tls.X25519MLKEM768, tls.X25519, tls.CurveP256),
		},
		{
			Name: "all-groups", Server: "crypto/tls with the three hybrids and X25519, secp256r1, secp384r1",
			Working: true, Completes: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
				"X25519", "secp256r1", "secp384r1"}, Class: "hybrid-preferred",
			Start: real(tls13, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
				tls.X25519, tls.CurveP256, tls.CurveP384),
		},
		{
			Name: "classical-preferred", Server: "crypto/tls that takes X25519 before X25519MLKEM768",
			Working: true, Completes: []string{"X25519MLKEM768", "X25519"}, Class: "hybrid-supported-not-preferred",
			Start: func() (string, func(), error) {
				return StartTLSOrdered([]tls.CurveID{tls.X25519, tls.X25519MLKEM768}, tls13)
			},
		},
		{
			Name: "hybrid-only", Server: "crypto/tls with SecP256r1MLKEM768 and SecP384r1MLKEM1024",
			Working: true, Completes: []string{"SecP256r1MLKEM768", "SecP384r1MLKEM1024"}, Class: "hybrid-only",
			Start: real(tls13, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024),
		},
		{
			Name: "classical-only", Server: "crypto/tls with X25519, secp256r1, secp384r1",
			Working: true, Completes: []string{"X25519", "secp256r1", "secp384r1"}, Class: "classical-only",
			Start: real(tls13, tls.X25519, tls.CurveP256, tls.CurveP384),
		},
		{
			Name: "secp521r1-only", Server: "crypto/tls with secp521r1",
			Working: true, Completes: []string{"secp521r1"}, Class: "classical-only",
			Start: real(tls13, tls.CurveP521),
		},
		{
			Name: "tls12-only", Server: "crypto/tls up to TLS 1.2, with X25519MLKEM768, X25519, secp256r1",
			Working: true, Class: "no-tls13",
			// Answers about classical groups there are about TLS 1.2, not the question.
			NotAsked: []string{"X25519", "secp256r1", "secp384r1", "secp521r1"},
			Start:    real(tls.VersionTLS12, tls.X25519MLKEM768, tls.X25519, tls.CurveP256),
		},
		{
			Name: "stub-hello-only", Server: "a valid ServerHello for X25519MLKEM768, then nothing",
			Start: stub(Choose(tls.X25519MLKEM768)),
		},
		{
			Name: "stub-short-share", Server: "a ServerHello for X25519MLKEM768 with a share one byte short",
			Start: stub(WrongLength(tls.X25519MLKEM768)),
		},
		{
			Name: "stub-retry-then-close", Server: "a HelloRetryRequest for X25519MLKEM768, then it closes",
			Start: stub(Retry(tls.X25519MLKEM768)),
		},
		{
			Name: "stub-alert", Server: "a handshake_failure alert for everything",
			Start: stub(Alert(40)),
		},
		{
			Name: "stub-garbage", Server: "random bytes",
			Start: stub(Garbage()),
		},
		{
			Name: "stub-silent", Server: "it reads the ClientHello and says nothing",
			Start: stub(Hang()),
		},
		{
			Name: "lone-hybrid-times-out", Server: "a hybrid server; a ClientHello with only X25519MLKEM768 gets no answer",
			Working: true, Completes: []string{"X25519MLKEM768", "X25519"}, Class: "hybrid-preferred",
			Start: faulty(Hang()),
		},
		{
			Name: "lone-hybrid-refused", Server: "a hybrid server; a ClientHello with only X25519MLKEM768 gets handshake_failure",
			Working: true, Completes: []string{"X25519MLKEM768", "X25519"}, Class: "hybrid-preferred",
			Start: faulty(Alert(40)),
		},
	}
}
