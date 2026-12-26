# Build log

## Q0: scaffold and local lab (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `go run ./cmd/quantalens --version`: prints `quantalens 0.1.0-dev` and the experimental notice.

Decisions:
- The module path is `quantalens`: there is no remote yet. No dependencies outside the standard library.
- `lab.StartTLS` returns `(addr, stop, err)`.
- crypto/tls picks its own key exchange order: hybrid first. The order of `CurvePreferences` does not count.
- Stub scripts send a ServerHello whatever the client offered. The share is random bytes: a Go client
  accepts it and then waits for the encrypted rest, which never comes.
- The lab keeps its own table of server share lengths, so that the tests do not check the scanner against
  its own table.
- No README yet: the plan puts it in Q6.
- LICENSE is MIT, the plan's default, with the same holder as `swapbench`.

## Q1: ClientHello builder and ServerHello parser (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `go test ./internal/wire`: pass.
- `go test ./internal/wire -fuzz=FuzzParseServerHello -fuzztime=30s`: pass, 3.9 million executions with 4
  workers, no failing input.

RFC 10024 (August 2026), read on 2026-12-26 from https://www.rfc-editor.org/rfc/rfc10024.txt, SHA-256
`5efcfacef53549ec4ff57450dfec28085b34cf3f34d829c541c0ddbe19230dfe`:
- Code points, section 7: X25519MLKEM768 4588 (0x11EC, 7.1), SecP256r1MLKEM768 4587 (0x11EB, 7.2),
  SecP384r1MLKEM1024 4589 (0x11ED, 7.3).
- Client shares, section 4.1: 1216, 1249, 1665 bytes. Server shares, section 4.2: 1120, 1153, 1665 bytes.
- Order, sections 4.1 and 4.2: ML-KEM first in X25519MLKEM768, ECDH first in the two others.
- No difference from the plan.

Decisions:
- `ClientHello` takes the offered groups and the groups that get a share, and returns records.
- `ReadResponse(io.Reader)` reads from a connection. `ParseServerHello([]byte)` is the same on bytes.
- The parser is strict: a change_cipher_spec or application data record before the answer, an alert in the
  middle of a message, or bytes behind a TLS 1.3 ServerHello in its record are errors.
- A TLS 1.2 ServerHello is returned with version 0x0303 and group 0.
- The share length is reported as sent. The prober compares it with the table.
