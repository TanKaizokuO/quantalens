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
