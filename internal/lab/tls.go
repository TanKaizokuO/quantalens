// Package lab starts TLS servers on loopback with known behaviour, so that the
// scanner can be tested against answers that are known in advance.
//
// Experimental. Not audited. Not for production use.
package lab

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

// connLimit is the longest one connection to a lab server may live.
const connLimit = 30 * time.Second

// StartTLS starts a real crypto/tls server on 127.0.0.1 that offers these key
// exchange groups, up to maxVersion. crypto/tls uses its own preference order,
// not the order of groups: it takes a hybrid group whenever both sides have
// one. stop closes every connection and returns after all goroutines ended.
func StartTLS(groups []tls.CurveID, maxVersion uint16) (addr string, stop func(), err error) {
	config, err := newConfig(groups, maxVersion)
	if err != nil {
		return "", nil, err
	}
	return serveTLS(config)
}

// newConfig is a server configuration with a fresh certificate.
func newConfig(groups []tls.CurveID, maxVersion uint16) (*tls.Config, error) {
	if len(groups) == 0 {
		return nil, errors.New("lab: no groups")
	}
	cert, err := newCert()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		CurvePreferences:       slices.Clone(groups),
		MaxVersion:             maxVersion,
		SessionTicketsDisabled: true,
	}, nil
}

func serveTLS(config *tls.Config) (string, func(), error) {
	return serve(func(conn net.Conn) {
		server := tls.Server(conn, config)
		if server.Handshake() != nil {
			return
		}
		// Read until the client closes, so that it sees a clean end.
		_, _ = io.Copy(io.Discard, server)
		_ = server.Close()
	})
}

// serve accepts on a free loopback port and runs handle for every connection.
func serve(handle func(net.Conn)) (string, func(), error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	var (
		mutex   sync.Mutex
		stopped bool
		open    = map[net.Conn]bool{}
		running sync.WaitGroup
	)
	running.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return // stop closed the listener
			}
			mutex.Lock()
			if stopped {
				mutex.Unlock()
				_ = conn.Close()
				continue
			}
			open[conn] = true
			mutex.Unlock()
			running.Go(func() {
				defer func() {
					_ = conn.Close()
					mutex.Lock()
					delete(open, conn)
					mutex.Unlock()
				}()
				_ = conn.SetDeadline(time.Now().Add(connLimit))
				handle(conn)
			})
		}
	})
	stop := sync.OnceFunc(func() {
		mutex.Lock()
		stopped = true
		_ = listener.Close()
		for conn := range open {
			_ = conn.Close()
		}
		mutex.Unlock()
		running.Wait()
	})
	return listener.Addr().String(), stop, nil
}
