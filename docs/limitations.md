# Limitations

Experimental. Not audited. Not for production use. This is a portfolio and learning project.

## What was tested

- Lab servers only, on `127.0.0.1`: Go `crypto/tls` servers and scripted stubs that send fixed bytes. No real
  public server, load balancer, CDN, proxy or middlebox.
- The automated tests and the accuracy table use one TLS implementation, Go's, and the scanner is written in
  Go too. nginx, HAProxy, Envoy and OpenSSL servers are not part of `make check`. (Six OpenSSL servers were
  checked by hand once; see the Q2 entry of the [build log](build-log.md).)
- The accuracy lab is this project's own and small, and its servers were chosen around the cases QuantaLens is
  meant to handle. It says nothing about how often any tool is right on real servers.
- No performance claim.

## What a scan cannot see

- **TLS over TCP only.** No QUIC, no STARTTLS, no SSH, no client certificates.
- **Six groups:** X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1. Pure
  ML-KEM groups, X448, secp521r1 and finite field groups are not probed. A server with only pure ML-KEM is not
  recognised.
- **`supported` means a ServerHello, not a finished handshake.** The probe reads the first answer and hangs up.
  A server that names a group with a share of the right length and then cannot finish still shows that group as
  `supported`. It gets no hybrid class, because the normal handshake that confirms the result fails. In
  [accuracy.md](accuracy.md) this is a wrong answer of QuantaLens (`stub-hello-only`).
- **A server that refuses a group only when it is offered alone shows it as `refused`.** The class is then
  inconclusive, but the group line is wrong (`lone-hybrid-refused` in the table).
- These also end in `inconclusive`: a server that closes the connection instead of sending an alert for a group
  it lacks, one that answers with a HelloRetryRequest carrying only a cookie, one that prefers secp521r1 over
  the hybrid groups it has, and one whose certificate or TLS 1.2 cipher suites a default Go client does not
  accept.
- A HelloRetryRequest is never counted as proof.
- **The preference is for one kind of client:** one that offers all six groups and sends key shares for
  X25519MLKEM768 and X25519. Another client may get another group.
- Certificates are not verified. The certificate signature algorithm is the one on the server's certificate, and
  the answer does not prove who the server is. Someone in the middle of the path decides what the scan sees.
- A name with several addresses is scanned at one of them.
- Eight connections for each target, one after another. A silent host takes up to eight times `--timeout`.
  Rate limits or connection filters can turn answers into `inconclusive`.

## What the gate cannot see

- The gate trusts both files. Whoever can change the baseline decides what counts as a loss. The files are not
  signed.
- A removed endpoint is a note and passes, as long as at least one endpoint remains. So if a scan drops some
  targets from the list, the gate passes with notes. Only a new file with no endpoint at all fails.
- An endpoint that is `inconclusive` in both files is a note and passes the default gate. It is printed, and it
  is not verified.
- Endpoints are matched by `bom-ref`, which is host and port. The same server under another name is a removed
  endpoint and a new one.
- Files from other tools are compared by algorithm name only. A loss on one server is not seen while another
  still lists the name, and no file written by another tool was tried: the fixtures for that case are written
  by hand.
- Only CycloneDX 1.6 is read, and files up to 10 MiB.
