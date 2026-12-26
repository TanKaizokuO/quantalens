// Package wire builds a TLS 1.3 ClientHello and reads the server's first
// answer. It never completes a handshake and keeps no private key.
//
// Experimental. Not audited. Not for production use.
package wire

import "slices"

// TLS "Supported Groups" code points. The three hybrid values are from RFC 10024
// section 7, the classical ones from RFC 8446 section 4.2.7.
const (
	X25519MLKEM768     uint16 = 0x11EC
	SecP256r1MLKEM768  uint16 = 0x11EB
	SecP384r1MLKEM1024 uint16 = 0x11ED
	X25519             uint16 = 0x001D
	SecP256r1          uint16 = 0x0017
	SecP384r1          uint16 = 0x0018
)

// Group is one key exchange group and the lengths of its key_exchange values.
type Group struct {
	ID          uint16
	Name        string
	Hybrid      bool // ECDH combined with ML-KEM
	ClientShare int
	ServerShare int
}

// The order is the one crypto/tls offers, so that a server which follows the
// client's order answers both alike. Hybrid lengths: RFC 10024 sections 4.1
// and 4.2.
var groups = []Group{
	{X25519MLKEM768, "X25519MLKEM768", true, 1216, 1120},
	{SecP256r1MLKEM768, "SecP256r1MLKEM768", true, 1249, 1153},
	{SecP384r1MLKEM1024, "SecP384r1MLKEM1024", true, 1665, 1665},
	{X25519, "X25519", false, 32, 32},
	{SecP256r1, "secp256r1", false, 65, 65},
	{SecP384r1, "secp384r1", false, 97, 97},
}

// Groups returns every group the scanner asks about, in the order it offers them.
func Groups() []Group { return slices.Clone(groups) }

// Lookup returns the group with this code point.
func Lookup(id uint16) (Group, bool) {
	i := slices.IndexFunc(groups, func(g Group) bool { return g.ID == id })
	if i < 0 {
		return Group{}, false
	}
	return groups[i], true
}
