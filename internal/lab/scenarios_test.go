package lab

import (
	"context"
	"crypto/tls"
	"net"
	"slices"
	"testing"
	"time"
)

// groupIDs maps the names of the questions to the code points.
var groupIDs = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "X25519": tls.X25519,
	"secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384, "secp521r1": tls.CurveP521,
}

// completes says whether a plain Go client that offers these groups finishes a
// TLS 1.3 handshake, and with which group.
func completes(t *testing.T, addr string, groups ...tls.CurveID) (tls.CurveID, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: groups,
	}}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().CurveID, true
}

// The labels are checked against the servers with crypto/tls alone, so that
// they do not come from a scanner that is being scored.
func TestScenarioLabels(t *testing.T) {
	scenarios := Scenarios()
	if len(scenarios) < 10 {
		t.Fatalf("%d scenarios, want at least 10", len(scenarios))
	}
	names := map[string]bool{}
	for _, s := range scenarios {
		if names[s.Name] {
			t.Errorf("two scenarios are named %s", s.Name)
		}
		names[s.Name] = true
		t.Run(s.Name, func(t *testing.T) {
			t.Parallel()
			addr, stop, err := s.Start()
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			for _, name := range s.Completes {
				if !slices.Contains(Questions, name) {
					t.Errorf("%s is not a question", name)
				}
			}
			var offer []tls.CurveID
			for _, name := range s.Completes {
				offer = append(offer, groupIDs[name])
			}
			for _, name := range s.Asked() {
				group := groupIDs[name]
				want := slices.Contains(s.Completes, name)
				_, alone := completes(t, addr, group)
				together := false
				if want && !alone {
					// Offered among the others, it must still be the one used.
					others := slices.DeleteFunc(slices.Clone(offer), func(g tls.CurveID) bool { return g == group })
					got, ok := completes(t, addr, append([]tls.CurveID{group}, others...)...)
					together = ok && got == group
				}
				if got := alone || together; got != want {
					t.Errorf("%s: completes %v, labelled %v", name, got, want)
				}
			}
			if !s.Working && len(s.Completes) > 0 {
				t.Error("a server that does not work completes nothing")
			}
		})
	}
}
