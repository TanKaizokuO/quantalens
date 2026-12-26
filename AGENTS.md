# QuantaLens: agent guide

Shows which TLS servers really use post-quantum hybrid key exchange.
Experimental. Not audited. Not for production use.
The plan is `../BUILD_PLAN.md` sections 3 and 4. Read the last entry of `docs/build-log.md` first.

## Commands
- `make check`: gofmt, go vet, `go test -race -count=1 ./...`. Must pass offline before a phase is done.
- `go run ./cmd/quantalens --version` and `--help`.

## Layout
- `cmd/quantalens/`: the command line.
- `internal/lab/`: servers on loopback that the tests start, real ones and hostile ones.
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
