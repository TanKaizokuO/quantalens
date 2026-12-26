package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

// The fixtures are built here byte by byte, apart from the code under test.
func record(kind byte, fragment []byte) []byte {
	b := []byte{kind, 3, 3}
	b = binary.BigEndian.AppendUint16(b, uint16(len(fragment)))
	return append(b, fragment...)
}

func extension(number uint16, data ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, number)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

var (
	tls13Version = extension(43, 3, 4)
	someRandom   = bytes.Repeat([]byte{7}, 32)
)

// keyShare is a ServerHello key_share with a share of this length.
func keyShare(group uint16, length int) []byte {
	data := binary.BigEndian.AppendUint16(nil, group)
	data = binary.BigEndian.AppendUint16(data, uint16(length))
	return extension(51, append(data, make([]byte, length)...)...)
}

// message is a ServerHello handshake message with these extensions. With no
// extension at all the extensions field is left out, as TLS 1.2 may.
func message(random []byte, compression byte, extensions ...[]byte) []byte {
	body := []byte{3, 3}
	body = append(body, random...)
	body = append(body, 32)
	body = append(body, bytes.Repeat([]byte{9}, 32)...)
	body = append(body, 0x13, 0x01, compression)
	if len(extensions) > 0 {
		all := bytes.Join(extensions, nil)
		body = binary.BigEndian.AppendUint16(body, uint16(len(all)))
		body = append(body, all...)
	}
	return append([]byte{2, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

var (
	hybridHello = record(22, message(someRandom, 0, tls13Version, keyShare(0x11EC, 1120)))
	retryHello  = record(22, message(retryRandom, 0, tls13Version, extension(51, 0x11, 0xEB)))
	alert40     = record(21, []byte{2, 40})
)

// splitHello is hybridHello cut into records of size bytes.
func splitHello(size int) []byte {
	whole := hybridHello[5:]
	var b []byte
	for len(whole) > 0 {
		n := min(size, len(whole))
		b = append(b, record(22, whole[:n])...)
		whole = whole[n:]
	}
	return b
}

func TestParseServerHello(t *testing.T) {
	hybrid := ServerHello{Version: 0x0304, Cipher: 0x1301, Group: 0x11EC, ShareLen: 1120}
	good := []struct {
		name  string
		input []byte
		want  Response
	}{
		{"X25519MLKEM768", hybridHello, hybrid},
		{"split into three records", splitHello(400), hybrid},
		{"header split across records", splitHello(3), hybrid},
		{"X25519", record(22, message(someRandom, 0, tls13Version, keyShare(0x001D, 32))),
			ServerHello{Version: 0x0304, Cipher: 0x1301, Group: 0x001D, ShareLen: 32}},
		{"wrong length is reported as sent", record(22, message(someRandom, 0, tls13Version, keyShare(0x11EC, 1119))),
			ServerHello{Version: 0x0304, Cipher: 0x1301, Group: 0x11EC, ShareLen: 1119}},
		{"unknown extension", record(22, message(someRandom, 0, tls13Version, extension(0xff01, 0), keyShare(0x11EC, 1120))), hybrid},
		{"TLS 1.3 without key_share", record(22, message(someRandom, 0, tls13Version)),
			ServerHello{Version: 0x0304, Cipher: 0x1301}},
		{"TLS 1.2 without extensions", record(22, message(someRandom, 0)),
			ServerHello{Version: 0x0303, Cipher: 0x1301}},
		{"TLS 1.2 with more in the record", record(22, concat(message(someRandom, 0), []byte{11, 0, 0, 0})),
			ServerHello{Version: 0x0303, Cipher: 0x1301}},
		{"retry", retryHello, HelloRetry{Group: 0x11EB}},
		{"retry with only a cookie", record(22, message(retryRandom, 0, tls13Version, extension(44, 0, 1, 5))), HelloRetry{}},
		{"alert", alert40, Alert{Code: 40}},
		{"close_notify", record(21, []byte{1, 0}), Alert{Code: 0}},
	}
	for _, test := range good {
		t.Run(test.name, func(t *testing.T) {
			for name, reader := range map[string]io.Reader{
				"at once":       bytes.NewReader(test.input),
				"byte by byte":  iotest.OneByteReader(bytes.NewReader(test.input)),
				"half at times": iotest.HalfReader(bytes.NewReader(test.input)),
			} {
				got, err := ReadResponse(reader)
				if err != nil || got != test.want {
					t.Errorf("%s: got %#v, %v; want %#v", name, got, err, test.want)
				}
			}
		})
	}
}

func TestParseServerHelloRejects(t *testing.T) {
	helloOf := func(extensions ...[]byte) []byte { return record(22, message(someRandom, 0, extensions...)) }
	// A record that claims more than a plaintext record may hold.
	huge := append([]byte{22, 3, 3, 0x40, 0x01}, make([]byte, 0x4001)...)
	bad := []struct {
		name  string
		input []byte
	}{
		{"HTTP", []byte("HTTP/1.1 400 Bad Request\r\n\r\n")},
		{"application data", record(23, []byte{1, 2, 3})},
		{"change_cipher_spec", record(20, []byte{1})},
		{"record version 2", []byte{22, 2, 0, 0, 1, 2}},
		{"empty record", []byte{22, 3, 3, 0, 0}},
		{"record over 16 KiB", huge},
		{"short alert", record(21, []byte{2})},
		{"long alert", record(21, []byte{2, 40, 0})},
		{"alert inside a message", concat(record(22, hybridHello[5:20]), alert40)},
		{"another handshake message", record(22, []byte{11, 0, 0, 1, 0})},
		{"claimed length over 64 KiB", record(22, []byte{2, 1, 0, 0})},
		{"empty body", record(22, []byte{2, 0, 0, 0})},
		{"compression", record(22, message(someRandom, 1, tls13Version, keyShare(0x11EC, 1120)))},
		{"bytes after a TLS 1.3 hello", record(22, concat(hybridHello[5:], []byte{8}))},
		{"extension twice", helloOf(tls13Version, keyShare(0x11EC, 1120), keyShare(0x001D, 32))},
		{"supported_versions selects 1.2", helloOf(extension(43, 3, 3))},
		{"long supported_versions", helloOf(extension(43, 3, 4, 0))},
		{"empty share", helloOf(tls13Version, keyShare(0x11EC, 0))},
		{"group zero", helloOf(tls13Version, keyShare(0, 32))},
		{"share longer than the extension", helloOf(tls13Version, extension(51, 0x11, 0xEC, 4, 0x60, 1, 2))},
		{"bytes after the share", helloOf(tls13Version, extension(51, 0, 0x1D, 0, 1, 5, 6))},
		{"retry with a share", record(22, message(retryRandom, 0, tls13Version, keyShare(0x001D, 32)))},
		{"retry without supported_versions", record(22, message(retryRandom, 0, extension(51, 0, 0x1D)))},
	}
	for _, test := range bad {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseServerHello(test.input)
			if got != nil || !errors.Is(err, ErrMalformed) {
				t.Errorf("got %#v, %v; want only an ErrMalformed", got, err)
			}
		})
	}
}

func TestParseServerHelloTruncated(t *testing.T) {
	for name, input := range map[string][]byte{
		"hello":   hybridHello,
		"split":   splitHello(400),
		"retry":   retryHello,
		"alert":   alert40,
		"TLS 1.2": record(22, message(someRandom, 0)),
	} {
		for cut := range len(input) {
			if got, err := ParseServerHello(input[:cut]); got != nil || err == nil {
				t.Fatalf("%s cut at %d: got %#v, %v", name, cut, got, err)
			}
		}
	}
}

// countingReader never ends and notes how much was taken from it.
type countingReader struct {
	record []byte
	read   int
}

func (r *countingReader) Read(p []byte) (int, error) {
	n := copy(p, r.record[r.read%len(r.record):])
	r.read += n
	return n, nil
}

// A server that splits an endless message into tiny records is cut off.
func TestReadResponseCapsInput(t *testing.T) {
	// One announced message, then one byte of it per record.
	start := record(22, []byte{2, 0, 0xff, 0})
	endless := &countingReader{record: record(22, []byte{0})}
	_, err := ReadResponse(io.MultiReader(bytes.NewReader(start), endless))
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v, want ErrMalformed", err)
	}
	if total := len(start) + endless.read; total > 64<<10 {
		t.Errorf("read %d bytes, more than 64 KiB", total)
	}
}

func FuzzParseServerHello(f *testing.F) {
	f.Add(hybridHello)
	f.Add(splitHello(100))
	f.Add(retryHello)
	f.Add(alert40)
	f.Add(record(22, message(someRandom, 0)))
	f.Add([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	f.Fuzz(func(t *testing.T, input []byte) {
		got, err := ParseServerHello(input)
		if (got == nil) == (err == nil) {
			t.Fatalf("got %#v and %v", got, err)
		}
		slow, slowErr := ReadResponse(iotest.OneByteReader(bytes.NewReader(input)))
		if slow != got || (slowErr == nil) != (err == nil) {
			t.Fatalf("byte by byte: %#v, %v; at once: %#v, %v", slow, slowErr, got, err)
		}
		hello, ok := got.(ServerHello)
		if ok && (hello.ShareLen > len(input) || (hello.ShareLen > 0) != (hello.Group != 0)) {
			t.Fatalf("impossible ServerHello %#v from %d bytes", hello, len(input))
		}
	})
}
