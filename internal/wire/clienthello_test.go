package wire_test

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"quantalens/internal/lab"
	"quantalens/internal/wire"
)

// send writes a ClientHello to a lab server and reads the answer.
func send(t *testing.T, addr string, offer, shares []uint16) wire.Response {
	t.Helper()
	hello, err := wire.ClientHello("", offer, shares)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	response, err := wire.ReadResponse(conn)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func startTLS(t *testing.T, groups ...tls.CurveID) string {
	t.Helper()
	addr, stop, err := lab.StartTLS(groups, tls.VersionTLS13)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return addr
}

// A real server takes every share this package builds, which it only does for a
// well formed ML-KEM key and curve point, and answers with a share of the
// length the table expects.
func TestRealServerAcceptsEveryShare(t *testing.T) {
	var all []tls.CurveID
	for _, group := range wire.Groups() {
		all = append(all, tls.CurveID(group.ID))
	}
	addr := startTLS(t, all...)
	for _, group := range wire.Groups() {
		t.Run(group.Name, func(t *testing.T) {
			response := send(t, addr, []uint16{group.ID}, []uint16{group.ID})
			hello, ok := response.(wire.ServerHello)
			if !ok {
				t.Fatalf("got %#v, want a ServerHello", response)
			}
			if hello.Version != tls.VersionTLS13 || hello.Group != group.ID || hello.ShareLen != group.ServerShare {
				t.Errorf("got version %04x, group %04x, share %d; want 0304, %04x, %d",
					hello.Version, hello.Group, hello.ShareLen, group.ID, group.ServerShare)
			}
		})
	}
}

func TestRealServerRetryAndAlert(t *testing.T) {
	addr := startTLS(t, tls.SecP384r1MLKEM1024)
	offer := []uint16{wire.X25519MLKEM768, wire.SecP384r1MLKEM1024, wire.X25519}
	got := send(t, addr, offer, []uint16{wire.X25519MLKEM768, wire.X25519})
	if got != (wire.HelloRetry{Group: wire.SecP384r1MLKEM1024}) {
		t.Errorf("got %#v, want a HelloRetry for SecP384r1MLKEM1024", got)
	}
	got = send(t, addr, []uint16{wire.X25519}, []uint16{wire.X25519})
	if got != (wire.Alert{Code: 40}) {
		t.Errorf("got %#v, want alert 40, handshake_failure", got)
	}
}

// The server name goes out as SNI, an IP address does not.
func TestClientHelloServerName(t *testing.T) {
	for _, test := range []struct{ name, want string }{
		{"lab.example", "lab.example"},
		{"lab.example.", "lab.example"},
		{"127.0.0.1", ""},
		{"::1", ""},
		{"", ""},
	} {
		seen := make(chan string, 1)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = tls.Server(conn, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
				seen <- info.ServerName
				return nil, nil
			}}).Handshake() // fails for want of a certificate, after reading the hello
		}()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		hello, err := wire.ClientHello(test.name, []uint16{wire.X25519}, []uint16{wire.X25519})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(hello); err != nil {
			t.Fatal(err)
		}
		<-done
		conn.Close()
		listener.Close()
		select {
		case got := <-seen:
			if got != test.want {
				t.Errorf("%q: server saw name %q, want %q", test.name, got, test.want)
			}
		default:
			t.Errorf("%q: the server did not accept the ClientHello", test.name)
		}
	}
}

// The client share lengths of RFC 10024 section 4.1.
func TestClientShareLengths(t *testing.T) {
	want := map[uint16]int{0x11EC: 1216, 0x11EB: 1249, 0x11ED: 1665, 0x001D: 32, 0x0017: 65, 0x0018: 97}
	for id, length := range want {
		group, ok := wire.Lookup(id)
		if !ok || group.ClientShare != length {
			t.Errorf("group %04x: table says %d, want %d", id, group.ClientShare, length)
		}
	}
	if len(wire.Groups()) != len(want) {
		t.Errorf("%d groups, want %d", len(wire.Groups()), len(want))
	}
}

func TestClientHelloRejects(t *testing.T) {
	for name, groups := range map[string][2][]uint16{
		"nothing offered":   {nil, nil},
		"share not offered": {{wire.X25519}, {wire.SecP256r1}},
		"unknown group":     {{0x1234}, {0x1234}},
	} {
		if _, err := wire.ClientHello("", groups[0], groups[1]); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
