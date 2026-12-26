package wire

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"testing"
)

// The generated shares have the lengths and the part order of RFC 10024
// section 4.1: each part parses on its own as what it should be.
func TestShareLayout(t *testing.T) {
	kem768 := func(b []byte) error { _, err := mlkem.NewEncapsulationKey768(b); return err }
	kem1024 := func(b []byte) error { _, err := mlkem.NewEncapsulationKey1024(b); return err }
	point := func(curve ecdh.Curve) func([]byte) error {
		return func(b []byte) error { _, err := curve.NewPublicKey(b); return err }
	}
	type part struct {
		length int
		parse  func([]byte) error
	}
	for id, parts := range map[uint16][]part{
		0x11EC: {{1184, kem768}, {32, point(ecdh.X25519())}},
		0x11EB: {{65, point(ecdh.P256())}, {1184, kem768}},
		0x11ED: {{97, point(ecdh.P384())}, {1568, kem1024}},
		0x001D: {{32, point(ecdh.X25519())}},
		0x0017: {{65, point(ecdh.P256())}},
		0x0018: {{97, point(ecdh.P384())}},
	} {
		share, err := newShare(id)
		if err != nil {
			t.Fatalf("group %04x: %v", id, err)
		}
		total := 0
		for _, p := range parts {
			total += p.length
		}
		if len(share) != total {
			t.Errorf("group %04x: share of %d bytes, want %d", id, len(share), total)
			continue
		}
		for i, p := range parts {
			if err := p.parse(share[:p.length]); err != nil {
				t.Errorf("group %04x: part %d: %v", id, i, err)
			}
			share = share[p.length:]
		}
	}
}
