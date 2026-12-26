package wire

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Record and message types, versions and extension numbers (RFC 8446).
const (
	recordAlert     = 21
	recordHandshake = 22

	typeClientHello = 1
	typeServerHello = 2

	versionTLS12 uint16 = 0x0303
	versionTLS13 uint16 = 0x0304

	extensionServerName          = 0
	extensionSupportedGroups     = 10
	extensionSignatureAlgorithms = 13
	extensionSupportedVersions   = 43
	extensionKeyShare            = 51

	maxRecord = 16384
)

var (
	cipherSuites = []uint16{0x1301, 0x1302, 0x1303}
	// Everything a server may sign with, so that no server refuses for the
	// signature when the question is the group. No signature is ever checked.
	signatureSchemes = []uint16{
		0x0403, 0x0503, 0x0603, // ECDSA
		0x0807, 0x0808, // Ed25519, Ed448
		0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b, // RSA-PSS
		0x0401, 0x0501, 0x0601, // RSA PKCS#1
		0x0904, 0x0905, 0x0906, // ML-DSA
	}
)

// ClientHello returns the records of a TLS 1.3 only ClientHello that offers the
// groups in offer and carries a fresh key share for each group in shares.
// serverName is sent as SNI unless it is empty or an IP address. The private
// halves of the shares are dropped at once.
func ClientHello(serverName string, offer, shares []uint16) ([]byte, error) {
	if len(offer) == 0 {
		return nil, errors.New("wire: no group to offer")
	}
	var keyShares []byte
	for _, id := range shares {
		if !slices.Contains(offer, id) {
			return nil, fmt.Errorf("wire: share for group 0x%04x that is not offered", id)
		}
		share, err := newShare(id)
		if err != nil {
			return nil, err
		}
		keyShares = binary.BigEndian.AppendUint16(keyShares, id)
		keyShares = appendVector16(keyShares, share)
	}
	random := make([]byte, 32)
	sessionID := make([]byte, 32) // middlebox compatibility mode
	_, _ = rand.Read(random)      // never fails
	_, _ = rand.Read(sessionID)

	var extensions []byte
	extension := func(number uint16, data []byte) {
		extensions = binary.BigEndian.AppendUint16(extensions, number)
		extensions = appendVector16(extensions, data)
	}
	name := strings.TrimSuffix(serverName, ".")
	if _, err := netip.ParseAddr(name); err != nil && name != "" {
		if len(name) > 255 {
			return nil, errors.New("wire: server name is too long")
		}
		entry := appendVector16([]byte{0}, []byte(name)) // name_type host_name
		extension(extensionServerName, appendVector16(nil, entry))
	}
	extension(extensionSupportedGroups, appendVector16(nil, uint16s(offer)))
	extension(extensionSignatureAlgorithms, appendVector16(nil, uint16s(signatureSchemes)))
	extension(extensionSupportedVersions, append([]byte{2}, uint16s([]uint16{versionTLS13})...))
	extension(extensionKeyShare, appendVector16(nil, keyShares))

	body := binary.BigEndian.AppendUint16(nil, versionTLS12) // legacy_version
	body = append(body, random...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = appendVector16(body, uint16s(cipherSuites))
	body = append(body, 1, 0) // no compression
	body = appendVector16(body, extensions)

	message := []byte{typeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	message = append(message, body...)

	var records []byte
	for fragment := range slices.Chunk(message, maxRecord) {
		// The first ClientHello says TLS 1.0 in the record header.
		records = append(records, recordHandshake, 3, 1)
		records = appendVector16(records, fragment)
	}
	return records, nil
}

// newShare makes a real client key_exchange value, because a server must check
// an ML-KEM encapsulation key and a curve point. The order of the two parts
// follows RFC 10024 section 4.1: ML-KEM first in X25519MLKEM768, ECDH first in
// the two others.
func newShare(id uint16) ([]byte, error) {
	switch id {
	case X25519MLKEM768:
		return hybridShare(ecdh.X25519(), mlkem768, false)
	case SecP256r1MLKEM768:
		return hybridShare(ecdh.P256(), mlkem768, true)
	case SecP384r1MLKEM1024:
		return hybridShare(ecdh.P384(), mlkem1024, true)
	case X25519:
		return ecdhShare(ecdh.X25519())
	case SecP256r1:
		return ecdhShare(ecdh.P256())
	case SecP384r1:
		return ecdhShare(ecdh.P384())
	}
	return nil, fmt.Errorf("wire: no key share for group 0x%04x", id)
}

func hybridShare(curve ecdh.Curve, kem func() ([]byte, error), ecdhFirst bool) ([]byte, error) {
	point, err := ecdhShare(curve)
	if err != nil {
		return nil, err
	}
	encapsulationKey, err := kem()
	if err != nil {
		return nil, err
	}
	if ecdhFirst {
		return append(point, encapsulationKey...), nil
	}
	return append(encapsulationKey, point...), nil
}

func ecdhShare(curve ecdh.Curve) ([]byte, error) {
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}

func mlkem768() ([]byte, error) {
	key, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return key.EncapsulationKey().Bytes(), nil
}

func mlkem1024() ([]byte, error) {
	key, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return key.EncapsulationKey().Bytes(), nil
}

func uint16s(values []uint16) []byte {
	var b []byte
	for _, v := range values {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

// appendVector16 appends data with its two byte length in front.
func appendVector16(b, data []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}
