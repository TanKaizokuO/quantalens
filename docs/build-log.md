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

## Q2: prober and classification (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `go test ./internal/probe -run TestClassify -v`: pass. All six classes: hybrid-preferred,
  hybrid-supported-not-preferred, hybrid-only, classical-only, no-tls13, inconclusive.

Also checked by hand (not part of `make check`):
- `go test -race -count=5` for `internal/probe`, `internal/lab` and `cmd/quantalens`: pass.
- Six OpenSSL 3.5.10 servers (Node v24.24.0) on 127.0.0.1, each classified as configured:
  `X25519MLKEM768/X25519` and `X25519MLKEM768:X25519` hybrid-preferred, `X25519/X25519MLKEM768`
  hybrid-supported-not-preferred, `SecP256r1MLKEM768:SecP384r1MLKEM1024` hybrid-only,
  `X25519:prime256v1` classical-only, TLS 1.2 only no-tls13.
- staticcheck: not run to a result. The installed build cannot load the Go 1.27 standard library.

Decisions on classification (the plan leaves these open):
- A TLS 1.3 class needs all three to agree: a proven group, the preference connection and a normal
  handshake. The one exception is a server with secp521r1 only: the probes do not ask for it, the normal
  handshake does, and it is classical-only when every probe was refused.
- A disagreement sets `conflict: true` and the class is inconclusive. A normal handshake that fails after a
  group was proven is a disagreement. So a stub that sends a valid ServerHello and nothing more has
  `supported` for that group, but no hybrid class.
- Only the alerts handshake_failure, protocol_version and insufficient_security, or a TLS 1.2 ServerHello,
  mean `refused`. Any other alert, a HelloRetryRequest, a closed connection or a timeout mean `unknown`.
- An unknown group blocks a class only when the class depends on it. classical-only needs every hybrid group
  refused, hybrid-only needs every classical group refused.
- A HelloRetryRequest on the preference connection names the preferred group only if that group's own
  connection proved it.
- `--concurrency` counts targets. The 8 connections to one target run one after another, to the address the
  first one reached. `--timeout` is per connection, so a silent host takes up to 8 times that.
- The certificate signature is the signature algorithm on the server's certificate, not the one used in the
  handshake.

Known limits, all of which end in inconclusive and never in a wrong class:
- A server that closes the connection instead of sending an alert for a group it lacks.
- A server that answers with a HelloRetryRequest that carries only a cookie.
- A server that prefers secp521r1 over the hybrid groups it has.
- A server whose certificate or TLS 1.2 cipher suites a default Go client does not accept.

Deviations:
- `internal/lab` got `StartTLSOrdered`, a real server with a chosen preference (crypto/tls alone always
  takes hybrid first), and `StartFault`, a front that spoils single group probes.
- Q2 is above the plan's guide of about 10 files or 30 edits, mostly tests.

## Q3: CycloneDX CBOM output (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `go test ./internal/cbom`: pass. With `specVersion` taken out of the golden file (tried on a copy), it
  fails: `missing property 'specVersion'`. `TestSchemaRefusesAMissingRequiredField` keeps that checked for
  six required fields.
- `go test ./internal/cbom` in a network namespace without a network (`unshare -rn`): pass.

Schemas (details in `testdata/README.md`): tag `1.6.2` of the CycloneDX specification repository.
`bom-1.6.schema.json` SHA-256 `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d`.
The plan names cyclonedx.org. On 2026-12-26 `https://cyclonedx.org/schema/spdx.schema.json` returned a
503 error page with status 200, so all three files come from the repository tag. The cyclonedx.org copies
of the other two (bom SHA-256 `1ebcb88a2c845ecb6ff7bee7aeabdff9422cb0347f3d6875b241bd444b7e098f`) parse to
the same content as the tagged files.

Decisions:
- Test-only dependency: `github.com/santhosh-tekuri/jsonschema/v6` v6.0.3. Its loader is replaced by one
  that refuses everything, so a reference cannot be fetched.
- No `serialNumber`: it is random, and equal scans must give equal bytes. `--timestamp` takes no value and
  adds the current time in UTC.
- A conflict is carried as `quantalens:class` inconclusive and `quantalens:conflict` true. Groups without an
  answer are listed as `quantalens:unknown-group`, because `cryptoRefArray` holds only proven ones.
- A secp521r1-only server gets an asset for that group, shown by the completed handshake.
- The protocol version is left out for an inconclusive endpoint without a proven group.
- A target given twice is a usage error with `--cbom`: two assets would share a `bom-ref`.
- A file that cannot be written is exit 1.

Deviations:
- `internal/probe` `describe` now leaves addresses out of socket errors. The local port in them changed with
  every connection, so two scans of an unreachable server differed.

## Q4: CBOM diff and gate (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `go run ./cmd/quantalens diff testdata/diff/a-old.json testdata/diff/a-new.json; test $? -eq 1`: pass. It
  names `tls:a.example:443` as `hybrid-lost` and does not mention B.
- Each of the eight places that report a regression was deleted in turn on a copy. `go test ./internal/diff`
  failed every time.
- `make check` from a fresh clone: pass, also in a network namespace that has loopback only
  (`unshare -rn`, then `ip link set lo up`).

Correction to Q3: the run there in a network namespace had loopback down. `TestScansAreReproducible` passed
although no server was reached, because it only compared two scans. It now also checks the classes, and it
passes with loopback up.

Decisions:
- An endpoint is a component with a `quantalens:class` property. Hybrid support lost means that the endpoint
  has no proven hybrid group left. Dropping one of several is a change, not a regression.
- Regressions beyond the plan's list: an inconclusive endpoint that now answers without hybrid; a bom-ref
  that is still there without its class (counts as became inconclusive); an inconclusive endpoint that had a
  proven hybrid group and has none now.
- An endpoint that is inconclusive in both files is a note, so the default gate passes it. It is never silent.
- `--fail-on any` fails on every difference, a removed endpoint too.
- CBOMs from other tools: their assets have no quantalens endpoint, whatever `evidence` or bom-refs they
  carry, so the two files are compared by algorithm name as a whole, and the output says that this is weaker.
  A name with `mlkem` or `kyber` in it that is gone is a regression. Case, `-` and `_` do not matter. The same
  comparison runs when one of our files holds an algorithm that no endpoint refers to.
- Refused with exit 2: more than 10 MiB, not JSON, a name twice in an object, a bom-ref twice anywhere, a
  CycloneDX version other than 1.6, no endpoint and no algorithm, a dangling `cryptoRefArray` entry, an unknown
  class, and a class that contradicts the listed groups. 1.7 is refused because it moves the references of
  a protocol to another field, which this loader does not read.
- Printed texts from a file lose every control and formatting character and are cut at 500 characters.
- The diff reads with `encoding/json/v2`: names are case sensitive and duplicates are errors.

Known limits:
- A new inventory in which every endpoint is gone, but which still holds an algorithm, passes the default
  gate with a note for each endpoint. The plan says that a removed endpoint is no regression.
- Name comparison does not see a loss on one server while another still lists the name, nor a tool that
  lists a hybrid group as two separate algorithms losing only the classical half.
- No file written by another tool was tried. The fixtures for that case are written by hand.

Deviations:
- Q4 is above the plan's guide of about 10 files or 30 edits, mostly fixtures and tests.

## Gate fix after Q4 (2026-12-26): DONE

A new file without any quantalens endpoint passed the default gate as long as the algorithms were still
listed: every endpoint was only a note. A broken scan looked like a pass. Reproduced with
`testdata/diff/a-old.json` against a copy without its `tls:` components: exit 0. It is now exit 1.

This replaces the first "Known limits" entry of Q4. The rule now: when the old file has endpoints and the new
file has none, the gate fails with `no-endpoints-left`, and each endpoint is still listed as removed. A
removed endpoint while others remain is still a note. This also holds when the new file is from another tool.

Tests: `TestNoEndpointsLeftFails` is new and failed before the fix. Both cases of `TestOtherToolAsNewFile`
have a new file without endpoints. Their exact lists of regressions now include `no-endpoints-left`. The
second one asked for a passing gate before; it now asks for that rule as the only regression, so it still
checks that the other spelling of a name is not reported as lost.

Still so: if some endpoints remain, the others can all be gone and the gate passes with notes.

## Q5: accuracy table (2026-12-26): DONE

Acceptance:
- `make accuracy`: pass, run in a network namespace with loopback only (`unshare -rn`, `ip link set lo up`,
  `UV_OFFLINE=1`), so neither tool could reach another host. It rewrites `docs/results/accuracy.json` and
  `docs/accuracy.md` from 15 scenarios: 9 that complete a handshake, 2 of them behind a hostile front, and 6
  stubs that never do.
- `make check`: pass, without sslyze.

Result (group questions, 101 for each tool; correct / wrong / no answer / not reported): QuantaLens
56 / 2 / 30 / 13, sslyze 7.0.1 50 / 2 / 49 / 0. Class questions: QuantaLens 7 / 0 / 8 / 0, sslyze reports none.

Order of work: `internal/lab/scenarios.go` with the labels was written before either tool ran against these
servers (SHA-256 `15e045628655cd64008d12670438a2d3744041b1672de08ae3d0932a829ce399`, 2026-12-26 10:17 IST), and
a plain Go client agreed with every label. One comment in that file was corrected afterwards. No label and no
server changed.

QuantaLens mistakes found:
- **Fixed:** a connection that ran into its time limit could report `read: use of closed network connection`
  in place of `timeout`, depending on which of two timers came first. Equal scans of a silent server then gave
  different CBOMs. `TestEndedScanSaysWhy` failed before the fix. No class or status was affected. The table is
  from a run after the fix.
- **Wrong answer, by design, not changed:** `stub-hello-only` shows X25519MLKEM768 as `supported` although no
  handshake can finish. `supported` is defined on the ServerHello. The class is inconclusive.
- **Wrong answer, not changed:** `lone-hybrid-refused` shows X25519MLKEM768 as `refused` although the server
  takes it among other groups. The class is inconclusive.

Decisions:
- Questions: seven groups (the six that are probed and secp521r1, which is not) and the class. secp521r1 is
  asked everywhere it can be, which shows what QuantaLens does not report.
- sslyze runs with `--tls_config disable`, which the plan does not name: without it, sslyze queues the other
  scan commands of its default profile. A null post-quantum list counts as `no`.
- sslyze counts a timeout as a rejected group. That is how `lone-hybrid-times-out` gets a `no`.
- Only sslyze's group lists, its status and the last line of its error are kept in the results. Its full output
  holds paths of this machine.
- `uvx` pins sslyze but not its dependencies. The nassl version that ran is recorded.
- The plan's stretch goal, the arXiv 2612.05462 lab in Docker, was not done.

## Q6: demo and README (2026-12-26): DONE

Acceptance:
- `make demo`: exit 0 in a network namespace with loopback only. It names server B as `hybrid-lost` and does
  not name server A. Output in `docs/results/demo.txt`.
- `TestDemo` (part of `make check`): the script exits 0 as it is, and 1 when nothing is lost, when the other
  server is downgraded and when a server does not start.
- `make check`: pass.

Decisions:
- `cmd/labserve` is new, outside the plan's layout: the script needs a server process that it can restart on
  the same port. The server takes a free port the first time and that port again after the restart, because
  the gate matches endpoints by host and port. `lab.StartTLSOn` was added for it. It listens on 127.0.0.1 only.
- `DEMO_DOWNGRADE` and `DEMO_GROUPS` exist so that the test can make the demo fail.
- The README quotes the accuracy table and the demo output. `TestReadmeQuotesTheResults` compares both with
  the committed files.
- The statements about sbom-tools and pqvet are those of plan section 2 (read on 2026-12-24). Neither was run,
  and they were not read again.
- No CI workflow: it is optional, and the repository has no remote.

Not done: the fuzz run of Q1 was not repeated (the parser did not change). No server other than the lab's was
scanned.
