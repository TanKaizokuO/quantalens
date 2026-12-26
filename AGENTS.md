# QuantaLens: agent guide

Shows which TLS servers really use post-quantum hybrid key exchange.
Experimental. Not audited. Not for production use.
The plan is `../BUILD_PLAN.md` sections 3 and 4. Read the last entry of `docs/build-log.md` first.

## Commands
- `make check`: gofmt, go vet, `go test -race -count=1 ./...`. Must pass offline before a phase is done.
- `make demo`: two lab servers, a baseline, one downgrade, the failed gate (`scripts/demo.sh`). Offline.
- `make accuracy`: QuantaLens and sslyze against the lab servers. Rewrites `docs/results/accuracy.json` and
  `docs/accuracy.md`. Needs uv. Not part of `make check`.
- `go run ./cmd/quantalens scan HOST:PORT...`: see `scan --help`. Only loopback lab servers here.
- `go run ./cmd/quantalens diff OLD NEW`: compare two inventories. Exit 1 when the gate fails, 2 on bad input.
- `go test ./internal/wire -fuzz=FuzzParseServerHello -fuzztime=30s`: fuzz the parser.

## Layout
- `cmd/quantalens/`: the command line.
- `internal/wire/`: the ClientHello and the parser of the server's first answer.
- `internal/probe/`: one connection per group, the preference connection, a normal handshake, the class.
- `internal/cbom/`: the CycloneDX 1.6 output.
- `internal/diff/`: loading two inventories, the regression rules, the report.
- `testdata/`: the CycloneDX schemas, the golden file and the diff fixtures.
- `internal/lab/`: servers on loopback that the tests start, real ones and hostile ones, and the labelled
  scenarios of the accuracy table (`scenarios.go`).
- `cmd/labserve/`: one lab server as a process, for the demo, and the test of `scripts/demo.sh`.
- `docs/limitations.md`: what was not tested and what neither the scan nor the gate can see.
- `cmd/labbench/`: runs the scenarios, scores the answers and renders `docs/accuracy.md`.
- `docs/build-log.md`: what each phase did, and every deviation from the plan.

## Safety rules
- Connect only to servers the program or test started itself, on `127.0.0.1`, port 0. No test, demo or
  manual check may contact a public host.
- Every command that takes a host name says in `--help`:
  "Scan only hosts you own or have written permission to test."
- Never implement a cryptographic primitive. `crypto/mlkem`, `crypto/ecdh` and the Go standard library only.
- Never write a private key to the repository, a file or a log.
- A group is supported only if a ServerHello selects it with a share of the right length. A
  HelloRetryRequest is never proof. A timeout or garbage is `inconclusive`, never `classical-only`.
- Never weaken or delete a test to get a pass. Results are reported as measured, with version and date.
- Do not push or add a remote without the owner's approval.
