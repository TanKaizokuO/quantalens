package lab

import (
	"crypto/tls"
	"io"
	"net"
	"slices"
	"time"
)

// StartTLSOrdered starts a real crypto/tls server that follows order: it takes
// the first group of order that the client offers. crypto/tls on its own always
// takes a hybrid group first, so this is how a lab server prefers a classical
// one.
func StartTLSOrdered(order []tls.CurveID, maxVersion uint16) (addr string, stop func(), err error) {
	config, err := newConfig(order, maxVersion)
	if err != nil {
		return "", nil, err
	}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		for _, group := range order {
			if slices.Contains(hello.SupportedCurves, group) {
				one := config.Clone()
				one.GetConfigForClient = nil
				one.CurvePreferences = []tls.CurveID{group}
				return one, nil
			}
		}
		return nil, nil // the handshake fails as usual
	}
	return serveTLS(config)
}

// StartFault starts a front for backend. A ClientHello that offers exactly one
// group, and that one is in faulted, gets the script. Everything else goes
// through to backend.
func StartFault(backend string, faulted []tls.CurveID, script Script) (addr string, stop func(), err error) {
	return serve(func(conn net.Conn) {
		hello, err := readClientHello(conn)
		if err != nil {
			return
		}
		if len(hello.groups) == 1 && slices.Contains(faulted, hello.groups[0]) {
			script.run(conn, hello)
			return
		}
		upstream, err := net.DialTimeout("tcp", backend, connLimit)
		if err != nil {
			return
		}
		defer upstream.Close()
		_ = upstream.SetDeadline(time.Now().Add(connLimit))
		if _, err := upstream.Write(hello.raw); err != nil {
			return
		}
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			_, _ = io.Copy(upstream, conn) // until the client closes, or stop
			_ = upstream.(*net.TCPConn).CloseWrite()
		}()
		_, _ = io.Copy(conn, upstream)
		_ = conn.(*net.TCPConn).CloseWrite()
		<-sent
	})
}
