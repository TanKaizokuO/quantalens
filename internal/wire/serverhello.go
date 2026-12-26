package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// maxInput is the most ReadResponse reads, record headers included.
const maxInput = 64 << 10

// Response is the server's first answer: a ServerHello, a HelloRetry or an Alert.
type Response interface{ response() }

// ServerHello is what a ServerHello says. Nothing in it is authenticated.
type ServerHello struct {
	Version uint16 // supported_versions, or else legacy_version
	Cipher  uint16
	Group   uint16 // 0 without a key_share
	// ShareLen is the length of the server's key_exchange value.
	ShareLen int
}

// HelloRetry is a HelloRetryRequest. It asks for another ClientHello and is no
// proof that the server can use the group.
type HelloRetry struct {
	Group uint16 // 0 if the request names none
}

// Alert is a TLS alert.
type Alert struct{ Code uint8 }

func (ServerHello) response() {}
func (HelloRetry) response()  {}
func (Alert) response()       {}

// ErrMalformed is wrapped by every error about bytes that are not a valid
// first answer of a TLS server.
var ErrMalformed = errors.New("not a valid TLS answer")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// retryRandom marks a ServerHello as a HelloRetryRequest (RFC 8446 section
// 4.1.3).
var retryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ParseServerHello is ReadResponse on bytes that are already there.
func ParseServerHello(b []byte) (Response, error) {
	return ReadResponse(bytes.NewReader(b))
}

// ReadResponse reads records until the server's ServerHello, HelloRetryRequest
// or alert is complete. It returns either a Response or an error, never both.
// A message may be split across records and reads. At most 64 KiB are read.
func ReadResponse(r io.Reader) (Response, error) {
	input := &io.LimitedReader{R: r, N: maxInput}
	var message []byte
	for {
		kind, fragment, err := readRecord(input)
		if err != nil {
			if input.N == 0 {
				return nil, malformed("more than %d bytes without a whole message", maxInput)
			}
			return nil, err
		}
		switch kind {
		case recordAlert:
			if len(message) != 0 || len(fragment) != 2 {
				return nil, malformed("broken alert")
			}
			return Alert{Code: fragment[1]}, nil
		case recordHandshake:
			message = append(message, fragment...)
		default:
			return nil, malformed("record type %d", kind)
		}
		if message[0] != typeServerHello {
			return nil, malformed("handshake message type %d", message[0])
		}
		if len(message) < 4 {
			continue
		}
		length := int(message[1])<<16 | int(message[2])<<8 | int(message[3])
		if length > maxInput-4 {
			return nil, malformed("ServerHello of %d bytes", length)
		}
		if len(message) < 4+length {
			continue
		}
		response, err := parseBody(message[4 : 4+length])
		if err != nil {
			return nil, err
		}
		// In TLS 1.3 the keys change after this message, so it ends its record
		// (RFC 8446 section 5.1). Older versions may pack more behind it.
		hello, ok := response.(ServerHello)
		if len(message) > 4+length && (!ok || hello.Version == versionTLS13) {
			return nil, malformed("bytes after a TLS 1.3 ServerHello in its record")
		}
		return response, nil
	}
}

// readRecord reads one plaintext record.
func readRecord(r io.Reader) (kind byte, fragment []byte, err error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, fmt.Errorf("read record header: %w", err)
	}
	// The type is checked first: other protocols fail here with a clear reason.
	if header[0] != recordAlert && header[0] != recordHandshake {
		return 0, nil, malformed("record type %d", header[0])
	}
	if header[1] != 3 {
		return 0, nil, malformed("record version 0x%02x%02x", header[1], header[2])
	}
	length := int(binary.BigEndian.Uint16(header[3:]))
	if length == 0 || length > maxRecord {
		return 0, nil, malformed("record of %d bytes", length)
	}
	fragment = make([]byte, length)
	if _, err := io.ReadFull(r, fragment); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, fmt.Errorf("read record: %w", err)
	}
	return header[0], fragment, nil
}

// cursor takes fields off the front of a message. After the first field that is
// too short, ok stays false.
type cursor struct {
	rest []byte
	ok   bool
}

func (c *cursor) take(n int) []byte {
	if !c.ok || n > len(c.rest) {
		c.ok = false
		return nil
	}
	b := c.rest[:n]
	c.rest = c.rest[n:]
	return b
}

func (c *cursor) uint8() int {
	if b := c.take(1); b != nil {
		return int(b[0])
	}
	return 0
}

func (c *cursor) uint16() uint16 {
	if b := c.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

// parseBody reads the body of a ServerHello message (RFC 8446 section 4.1.3).
func parseBody(body []byte) (Response, error) {
	c := &cursor{rest: body, ok: true}
	legacyVersion := c.uint16()
	random := c.take(32)
	sessionLength := c.uint8()
	c.take(sessionLength)
	cipher := c.uint16()
	compression := c.uint8()
	if !c.ok || sessionLength > 32 {
		return nil, malformed("ServerHello is too short")
	}
	if compression != 0 {
		return nil, malformed("compression method %d", compression)
	}
	retry := bytes.Equal(random, retryRandom)

	hello := ServerHello{Version: legacyVersion, Cipher: cipher}
	var group uint16
	var selected bool // supported_versions was there
	// Before TLS 1.3 the extensions may be missing altogether.
	if len(c.rest) > 0 {
		extensions := &cursor{rest: c.take(int(c.uint16())), ok: true}
		if !c.ok || len(c.rest) != 0 {
			return nil, malformed("wrong extensions length")
		}
		seen := map[uint16]bool{}
		for len(extensions.rest) > 0 {
			number := extensions.uint16()
			data := &cursor{rest: extensions.take(int(extensions.uint16())), ok: true}
			if !extensions.ok {
				return nil, malformed("extension is cut off")
			}
			if seen[number] {
				return nil, malformed("extension %d twice", number)
			}
			seen[number] = true
			switch number {
			case extensionSupportedVersions:
				hello.Version, selected = data.uint16(), true
			case extensionKeyShare:
				group = data.uint16()
				if !retry {
					hello.ShareLen = len(data.take(int(data.uint16())))
					if hello.ShareLen == 0 {
						data.ok = false
					}
				}
				if group == 0 {
					data.ok = false
				}
			default:
				continue
			}
			if !data.ok || len(data.rest) != 0 {
				return nil, malformed("broken extension %d", number)
			}
		}
	}
	// supported_versions may only select TLS 1.3 (RFC 8446 section 4.2.1).
	if selected && hello.Version != versionTLS13 {
		return nil, malformed("supported_versions selects 0x%04x", hello.Version)
	}
	if !selected && hello.Version > versionTLS12 {
		return nil, malformed("legacy_version 0x%04x", hello.Version)
	}
	if retry {
		if !selected {
			return nil, malformed("HelloRetryRequest without supported_versions")
		}
		return HelloRetry{Group: group}, nil
	}
	hello.Group = group
	return hello, nil
}
