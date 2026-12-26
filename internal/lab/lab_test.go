package lab

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// checkNoLeak fails when a goroutine of a lab server is still running.
func checkNoLeak(t *testing.T) {
	t.Helper()
	buffer := make([]byte, 1<<20)
	var stacks string
	// A goroutine can still be returning when the WaitGroup lets stop go on.
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); runtime.Gosched() {
		stacks = string(buffer[:runtime.Stack(buffer, true)])
		if !strings.Contains(stacks, "quantalens/internal/lab.serve") {
			return
		}
	}
	t.Errorf("a server goroutine is still running:\n%s", stacks)
}

// dial does a handshake with a standard Go client that offers one group.
func dial(t *testing.T, addr string, group tls.CurveID, timeout time.Duration) (tls.ConnectionState, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{
		// The lab certificate is self-signed and made for this run only.
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{group},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

func TestStartTLSNegotiates(t *testing.T) {
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519}
	addr, stop, err := StartTLS(groups, tls.VersionTLS13)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("address %q is not loopback", addr)
	}
	for _, group := range groups {
		t.Run(group.String(), func(t *testing.T) {
			state, err := dial(t, addr, group, 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if state.CurveID != group || state.Version != tls.VersionTLS13 {
				t.Errorf("got %v over %s, want %v over TLS 1.3", state.CurveID, tls.VersionName(state.Version), group)
			}
		})
	}
	stop()
	checkNoLeak(t)
}

func TestStartTLSMaxVersion(t *testing.T) {
	addr, stop, err := StartTLS([]tls.CurveID{tls.X25519}, tls.VersionTLS12)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	state, err := dial(t, addr, tls.X25519, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if state.Version != tls.VersionTLS12 {
		t.Errorf("got %s, want TLS 1.2", tls.VersionName(state.Version))
	}
}

func TestStartTLSNeedsGroups(t *testing.T) {
	if _, _, err := StartTLS(nil, tls.VersionTLS13); err == nil {
		t.Fatal("no error without groups")
	}
}

// Each script is checked with a real Go client, which cannot finish a
// handshake with a stub but says what it saw.
func TestStubs(t *testing.T) {
	tests := []struct {
		name   string
		script Script
		offer  tls.CurveID
		want   string // part of the client's error
	}{
		// The client takes this ServerHello and then waits for the rest, which
		// never comes.
		{"choose", Choose(tls.X25519MLKEM768), tls.X25519MLKEM768, "EOF"},
		{"wrong length", WrongLength(tls.X25519MLKEM768), tls.X25519MLKEM768, "invalid"},
		// A retry for the group that already has a share is illegal.
		{"retry", Retry(tls.X25519), tls.X25519, "HelloRetryRequest"},
		{"alert", Alert(40), tls.X25519, "handshake failure"},
		{"garbage", Garbage(), tls.X25519, "does not look like a TLS handshake"},
		{"hang", Hang(), tls.X25519, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			addr, stop, err := StartStub(test.script)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			timeout := 10 * time.Second
			if test.name == "hang" {
				timeout = 200 * time.Millisecond
			}
			_, err = dial(t, addr, test.offer, timeout)
			if err == nil {
				t.Fatal("the handshake succeeded")
			}
			var netErr net.Error
			if test.name == "hang" {
				if !errors.Is(err, context.DeadlineExceeded) && !(errors.As(err, &netErr) && netErr.Timeout()) {
					t.Errorf("got %v, want a timeout", err)
				}
			} else if !strings.Contains(err.Error(), test.want) {
				t.Errorf("got %q, want it to contain %q", err, test.want)
			}
			stop()
			checkNoLeak(t)
		})
	}
}

// stop must end a connection that the client still holds open.
func TestStopClosesOpenConnections(t *testing.T) {
	addr, stop, err := StartStub(Hang())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stop()
	checkNoLeak(t)
}
