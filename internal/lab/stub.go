package lab

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// A Script decides what a stub does after it read the ClientHello.
type Script struct {
	// reply gets the client's legacy_session_id and returns the bytes to send.
	reply func(sessionID []byte) []byte
	// hang keeps the connection open and sends nothing.
	hang bool
}

// serverShareLen is the length of the server's key_exchange value per group.
// The hybrid sizes are from RFC 10024 section 4.2. The lab keeps its own copy
// so that the tests do not check the scanner against its own table.
var serverShareLen = map[tls.CurveID]int{
	tls.X25519MLKEM768:     1120,
	tls.SecP256r1MLKEM768:  1153,
	tls.SecP384r1MLKEM1024: 1665,
	tls.X25519:             32,
	tls.CurveP256:          65,
	tls.CurveP384:          97,
}

// Choose sends a ServerHello that selects group with a share of the right
// length. The share is random bytes, so no handshake can be completed.
func Choose(group tls.CurveID) Script {
	return serverHelloWith(group, serverShareLen[group])
}

// WrongLength sends a ServerHello that names group with a share that is one
// byte short.
func WrongLength(group tls.CurveID) Script {
	return serverHelloWith(group, serverShareLen[group]-1)
}

// Retry sends a HelloRetryRequest for group and then closes.
func Retry(group tls.CurveID) Script {
	return Script{reply: func(sessionID []byte) []byte {
		keyShare := binary.BigEndian.AppendUint16(nil, uint16(group))
		return serverHello(retryRandom, sessionID, keyShare)
	}}
}

// Alert sends one fatal alert.
func Alert(code uint8) Script {
	return Script{reply: func([]byte) []byte {
		return []byte{21, 3, 3, 0, 2, 2, code}
	}}
}

// Garbage sends random bytes.
func Garbage() Script {
	return Script{reply: func([]byte) []byte {
		b := make([]byte, 512)
		_, _ = rand.Read(b)
		b[0] = 0xff // never a TLS record type
		return b
	}}
}

// Hang reads the ClientHello and then says nothing.
func Hang() Script { return Script{hang: true} }

// StartStub starts a server on 127.0.0.1 that reads one ClientHello per
// connection and then does what the script says.
func StartStub(script Script) (addr string, stop func(), err error) {
	return serve(func(conn net.Conn) {
		hello, err := readClientHello(conn)
		if err != nil {
			return
		}
		script.run(conn, hello)
	})
}

func (s Script) run(conn net.Conn, hello clientHello) {
	if s.hang {
		_, _ = io.Copy(io.Discard, conn) // until the client gives up or stop
		return
	}
	if _, err := conn.Write(s.reply(hello.sessionID)); err != nil {
		return
	}
	// Close the sending side and wait for the client. A plain close with unread
	// data would reset the connection and could destroy the reply.
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, conn)
}

func serverHelloWith(group tls.CurveID, length int) Script {
	return Script{reply: func(sessionID []byte) []byte {
		if length <= 0 {
			return nil // a group the lab does not know
		}
		share := make([]byte, length)
		_, _ = rand.Read(share)
		keyShare := binary.BigEndian.AppendUint16(nil, uint16(group))
		keyShare = binary.BigEndian.AppendUint16(keyShare, uint16(length))
		random := make([]byte, 32)
		_, _ = rand.Read(random)
		return serverHello(random, sessionID, append(keyShare, share...))
	}}
}

// retryRandom marks a ServerHello as a HelloRetryRequest (RFC 8446, 4.1.3).
var retryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// serverHello builds a TLS 1.3 ServerHello record.
func serverHello(random, sessionID, keyShare []byte) []byte {
	extensions := []byte{0, 43, 0, 2, 3, 4} // supported_versions: TLS 1.3
	extensions = append(extensions, 0, 51)  // key_share
	extensions = binary.BigEndian.AppendUint16(extensions, uint16(len(keyShare)))
	extensions = append(extensions, keyShare...)

	body := []byte{3, 3}
	body = append(body, random...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, 0x13, 0x01, 0) // TLS_AES_128_GCM_SHA256, no compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)

	message := []byte{2, 0, byte(len(body) >> 8), byte(len(body))}
	message = append(message, body...)
	record := []byte{22, 3, 3}
	record = binary.BigEndian.AppendUint16(record, uint16(len(message)))
	return append(record, message...)
}

// clientHello is what a script needs from the client's first message.
type clientHello struct {
	raw       []byte // every byte that was read, records included
	sessionID []byte
	groups    []tls.CurveID // supported_groups
}

var errNotClientHello = errors.New("lab: not a ClientHello")

// readClientHello reads records until one whole ClientHello arrived.
func readClientHello(r io.Reader) (clientHello, error) {
	var hello clientHello
	var message []byte
	for len(message) < 4 || len(message) < 4+int(message[1])<<16+int(message[2])<<8+int(message[3]) {
		header := make([]byte, 5)
		if _, err := io.ReadFull(r, header); err != nil {
			return clientHello{}, err
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		if header[0] != 22 || length == 0 || length > 16384 || len(message)+length > 1<<16 {
			return clientHello{}, fmt.Errorf("%w: record type %d, length %d", errNotClientHello, header[0], length)
		}
		fragment := make([]byte, length)
		if _, err := io.ReadFull(r, fragment); err != nil {
			return clientHello{}, err
		}
		hello.raw = append(append(hello.raw, header...), fragment...)
		message = append(message, fragment...)
	}
	// type(1) length(3) legacy_version(2) random(32), then the session ID.
	const sessionAt = 4 + 2 + 32
	if message[0] != 1 || len(message) <= sessionAt || len(message) < sessionAt+1+int(message[sessionAt]) {
		return clientHello{}, errNotClientHello
	}
	hello.sessionID = message[sessionAt+1 : sessionAt+1+int(message[sessionAt])]
	hello.groups = offeredGroups(message[sessionAt+1+len(hello.sessionID):])
	return hello, nil
}

// offeredGroups reads supported_groups from what follows the session ID in a
// ClientHello. It returns nothing when that is cut off.
func offeredGroups(b []byte) []tls.CurveID {
	// take returns the value behind a length of size bytes.
	take := func(size int) []byte {
		if len(b) < size {
			b = nil
			return nil
		}
		length := 0
		for _, c := range b[:size] {
			length = length<<8 | int(c)
		}
		if len(b) < size+length {
			b = nil
			return nil
		}
		value := b[size : size+length]
		b = b[size+length:]
		return value
	}
	take(2) // cipher_suites
	take(1) // compression_methods
	b = take(2)
	for len(b) >= 2 {
		number := binary.BigEndian.Uint16(b)
		b = b[2:]
		data := take(2)
		if number != 10 || len(data) < 2 {
			continue
		}
		var groups []tls.CurveID
		for list := data[2:]; len(list) >= 2; list = list[2:] {
			groups = append(groups, tls.CurveID(binary.BigEndian.Uint16(list)))
		}
		return groups
	}
	return nil
}
