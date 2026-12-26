package probe

import (
	"errors"
	"net"
	"testing"
)

// The local port changes with every connection and must not be in the text.
func TestDescribeLeavesAddressesOut(t *testing.T) {
	address := func(port int) net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port} }
	err := &net.OpError{Op: "read", Net: "tcp", Source: address(51234), Addr: address(443),
		Err: errors.New("connection reset by peer\x1b")}
	if got, want := describe(err), "read: connection reset by peer?"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
