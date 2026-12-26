# QuantaLens

Experimental. Not audited. Not for production use.

Which of your TLS servers really use post-quantum hybrid key exchange? QuantaLens asks each server, writes
what it could prove as a CycloneDX 1.6 cryptography inventory, and fails a build when a server loses it. It
never calls a server hybrid without proof.

**Scan only hosts you own or have written permission to test.**

## The demo

`make demo` starts two lab servers on `127.0.0.1`, scans them as a baseline, restarts server B without hybrid
and compares the two inventories. From one run ([docs/results/demo.txt](docs/results/demo.txt); ports differ
on every run):

```text
== gate ==
regression  tls:127.0.0.1:44339  hybrid-lost: hybrid key exchange is no longer proven: was hybrid-preferred, now classical-only
change      tls:127.0.0.1:44339  preferred-group-changed: preferred group was X25519MLKEM768, now X25519
change      tls:127.0.0.1:44339  algorithm-removed: X25519MLKEM768 is no longer listed
gate FAILED (--fail-on regression): 1 regression(s)

demo: OK: the gate failed, and named server B (127.0.0.1:44339) as the one that lost hybrid
```

The script exits 0 only if the gate failed and named server B, and only server B. A
[test](cmd/labserve/demo_test.go) breaks it on purpose and checks that it then exits non-zero.

## Set up and run

Needs Go 1.27 (the toolchain, 1.27.3, is downloaded by Go itself) and bash. Developed and tested on Linux.
`make accuracy` also needs [uv](https://docs.astral.sh/uv/).

```sh
make setup      # once, needs the network: Go modules
make check      # offline: format, vet, tests
make demo       # offline: the baseline, the downgrade, the failed gate
make accuracy   # the table against sslyze; the first run downloads it
```

```sh
go run ./cmd/quantalens scan host1.example:443 host2.example:443 --cbom current.cdx.json
go run ./cmd/quantalens diff baseline.cdx.json current.cdx.json   # exit 1 when the gate fails
```

## What a scan says

Each group gets its own connection that offers only that group. One more connection offers all six and shows
which the server prefers, and a normal Go handshake confirms the result.

A group is `supported` only when a ServerHello selects it with a key share of the right length (RFC 10024 for
the hybrids). A HelloRetryRequest is never proof.

| class | meaning |
|---|---|
| `hybrid-preferred` | hybrid and classical work, and the server picks hybrid |
| `hybrid-supported-not-preferred` | hybrid works, but the server picks a classical group |
| `hybrid-only` | hybrid works, and every classical group is refused |
| `classical-only` | every hybrid group is refused |
| `no-tls13` | the server has no TLS 1.3, so no hybrid key exchange |
| `inconclusive` | the answers do not prove a class, or contradict each other |

A timeout, garbage or an unexpected alert gives `inconclusive`, never `classical-only`. The exit code of
`scan` is 3 when any target is inconclusive.

## The gate

`diff` matches endpoints by `bom-ref` (host and port) and fails on a regression:

- hybrid support lost, or hybrid no longer preferred;
- TLS 1.3 lost;
- an endpoint that became `inconclusive`;
- a new endpoint without proven hybrid;
- an inconclusive endpoint that now answers without hybrid;
- **the old file has endpoints and the new one has none**, even if algorithms are still listed: a broken scan
  must not look like a pass.

Not a regression, but always printed:

- a removed endpoint, as long as others remain;
- **an endpoint that is inconclusive in both files.** It is a note and the default gate passes it. It is not
  verified, so read the notes. `--fail-on any` fails on every difference, but an endpoint that stays
  inconclusive is no difference.

Exit codes: 0 passed, 1 failed, 2 a file could not be understood. A file is never passed because it could not
be read. Inventories from other tools load too, but are compared by algorithm name only, which is weaker, and
the output says so.

## Accuracy, measured

Measured 2026-12-26 on loopback against 15 lab servers, with QuantaLens 0.1.0-dev and sslyze 7.0.1
([docs/accuracy.md](docs/accuracy.md), from [docs/results/accuracy.json](docs/results/accuracy.json)). The
question is whether a server completes a TLS 1.3 key exchange with a group, seven groups for each server.

| servers | tool | correct | wrong | no answer | not reported | asked |
|---|---|---:|---:|---:|---:|---:|
| working | QuantaLens | 50 | 1 | 1 | 7 | 59 |
| working | sslyze | 50 | 2 | 7 | 0 | 59 |
| broken and hostile | QuantaLens | 6 | 1 | 29 | 6 | 42 |
| broken and hostile | sslyze | 0 | 0 | 42 | 0 | 42 |
| all | QuantaLens | 56 | 2 | 30 | 13 | 101 |
| all | sslyze | 50 | 2 | 49 | 0 | 101 |

- **On the working servers both tools gave 50 correct answers.** QuantaLens was wrong once and sslyze twice.
- **QuantaLens was wrong twice in all.** It showed X25519MLKEM768 as `supported` on a stub that sends a
  ServerHello and can never finish, and as `refused` on a server that takes it only when other groups are
  offered too. Both servers were still classed `inconclusive`.
- **sslyze was wrong twice.** It showed X25519MLKEM768 as rejected on the two servers that do not answer it,
  or refuse it, when it is offered alone.
- **Each tool has questions it leaves out.** QuantaLens does not probe secp521r1. sslyze reports no preference
  and no class, and it did not get past its connectivity check on the server with only SecP256r1MLKEM768 and
  SecP384r1MLKEM1024.
- **On the six stubs, sslyze could not connect at all and left every question open.** QuantaLens's 6 correct
  answers there all come from the one stub that sends a `handshake_failure` alert.
- QuantaLens's class was right for 7 servers, wrong for none, and it gave no class for 8. Six of those 8 are
  stubs that are no working TLS server.

The lab is this project's own, small, and built around the cases QuantaLens is meant to handle. These numbers
are a test of those cases, not a ranking of the two tools.

## Other tools

Facts about other projects were read at their sources on 2026-12-24. Only sslyze was run here.

- **[sslyze](https://github.com/nabla-c0d3/sslyze)** is a mature TLS scanner. Since version 7.0.0,
  `--supported_groups` covers post-quantum and hybrid groups, pure ML-KEM and many groups that QuantaLens does
  not ask about. It checks far more than key exchange. For an audit of one server, use it. Its group result
  does not say which group the server prefers, and its JSON output is its own format, not a CycloneDX
  inventory.
- **[sbom-tools](https://github.com/sbom-tool/sbom-tools)** (v0.5.0) documents `--fail-on-crypto-regression`,
  with the loss of `X25519MLKEM768` as its own example. Its documentation says that it compares inventories,
  "not matched assets". If you already have CBOMs from elsewhere, look there first.
- **[pqvet](https://github.com/maile456/pqvet)** probes TLS and SSH, writes CBOMs and compares them, with the
  location in its keys (read in its source). It covers SSH; QuantaLens does not.

What QuantaLens adds is narrow: a ServerHello proof for each group and each endpoint, `inconclusive` instead
of a guess, and a gate that names the endpoint that lost hybrid.

## Limitations

Lab servers on loopback only, one TLS implementation, six groups, TLS over TCP. `supported` rests on the
ServerHello, not on a finished handshake. Read [docs/limitations.md](docs/limitations.md) before you rely on a
result.

## Future work

- **Real servers.** Test the scanner on servers outside the lab, only on hosts we own or have written
  permission to test. So far it has only been tried on local lab servers.
- **Proof from a finished handshake.** Complete a handshake for each group before calling it `supported`.
  Today a server that sends a valid ServerHello and then cannot finish still shows the group as `supported`.

MIT license.

## License

[MIT](LICENSE).
