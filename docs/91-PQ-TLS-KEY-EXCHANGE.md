# Post-quantum TLS key exchange on exits (`X25519MLKEM768`)

Status (2026-12-05): the engine provides a pure-Rust `X25519MLKEM768` group and
an exit server provider that accepts it. No exit uses it until its binary passes
`exit_server_crypto_provider()` to its TLS server builders; clients are
unchanged and still offer only classical groups.

## Why

An exit's TLS 1.3 handshake (QUIC on UDP 443, the TCP carrier on TCP 443) is
the only encryption on the browser proxy tier: a browser's HTTPS CONNECT or
MASQUE to the exit's cover domain carries no Warren seal. Chrome (since 131) and
Firefox already offer `X25519MLKEM768`, so an exit that accepts it gives that
traffic a post-quantum key exchange with no client release. Native clients
already carry the X-Wing `/v2` seal inside TLS (`90-PQ-HPKE-XWING.md`).

## The group

`warrenguard_tls::kx::X25519MLKEM768` (`crates/warrenguard-tls/src/kx.rs`),
IANA codepoint 0x11EC, RFC 10024. Built from the RustCrypto `ml-kem` 0.2 crate
(the one the X-Wing seal already uses) and `x25519-dalek` 2, with ring's system
RNG, so it runs on the ring provider and needs no C toolchain beyond the one
ring already uses.

| | layout (RFC 10024 section 4) | bytes |
|---|---|---|
| client share | ML-KEM-768 encapsulation key, then X25519 public | 1184 + 32 = 1216 |
| server share | ML-KEM-768 ciphertext, then X25519 public | 1088 + 32 = 1120 |
| shared secret | ML-KEM shared secret, then X25519 shared secret | 32 + 32 = 64 |

The ML-KEM part comes first in all three, the reverse of the group's name.

Checks, each refused with `PeerMisbehaved::InvalidKeyShare` (rustls sends
`illegal_parameter`), none carrying key material:

- a share of the wrong length, on either side;
- the FIPS 203 section 7.2 modulus check on the client's encapsulation key
  (`ml-kem` 0.2 reduces coefficients silently on decode, so `kx.rs` re-encodes
  and compares);
- an all-zero X25519 shared secret (RFC 8446 section 7.4.2), which refuses a
  low-order point.

ML-KEM decapsulation does not fail on a tampered ciphertext (implicit
rejection): the client derives a different secret and the handshake fails at
the Finished check.

Secrets: the ML-KEM decapsulation key is zeroized on drop by `ml-kem`; the
X25519 scalar, the keygen seeds, the encapsulation randomness and both
component secrets live in buffers `kx.rs` zeroizes on drop, early returns
included; the combined secret goes to rustls as a `SharedSecret`, which
zeroizes itself. Not covered: the intermediates inside `ml-kem` 0.2 and
`x25519-dalek`, the scalar copy `x25519()` takes by value, and stack copies left
by moves. Reading any of them needs a separate memory-disclosure bug. The
in-flight client state has no `Debug` implementation.

The group also implements `hybrid_component`, so a client that lists it before
`X25519` sends both key shares (as Chrome does) and completes with the classical
one when the server picks `X25519`. No client provider in the engine lists it
today.

## The exit provider

```rust
warrenguard_tls::exit_server_crypto_provider() // Arc<CryptoProvider>
warrenguard_tls::EXIT_SERVER_KX_GROUPS         // the pinned list
```

The ring provider with its key-exchange list replaced by
`[X25519MLKEM768, X25519, secp256r1, secp384r1]`: the hybrid, then the three
classical groups the rustls 0.23.46 ring default had. The list is pinned in
code because rustls 0.23.48 reorders the ring default (`secp384r1` first), and a
dependency bump must not change what an exit accepts unnoticed. Cipher suites,
signature algorithms and the key provider are the ring defaults.

Pass it as the `crypto_provider` argument of every server builder the exit
calls (`make_server_config`, `make_server_config_with_rotation`,
`make_server_config_x509`, `make_server_config_x509_sni`,
`build_server_rustls_config_x509`, `build_server_rustls_config_x509_sni`). The
same rustls config serves QUIC and the TCP carrier, so one provider covers both.

Group selection follows rustls 0.23: the server takes the first group in the
CLIENT's `supported_groups` list that it supports, and sends a HelloRetryRequest
only when the client sent no key share for that group. A browser lists the
hybrid first with its key share and gets it in one round trip. A client that
lists `X25519` first gets `X25519`; a classical-only client is served exactly
as before. One client shape gains a round trip: a client that lists the hybrid
first but sends only an `X25519` key share used to get `X25519` at once and now
gets a HelloRetryRequest for the hybrid. The server's CPU cost per hybrid
handshake (encapsulation key decode, encapsulation, a second X25519) has not
been benchmarked yet. The test
`client_order_decides_when_the_client_lists_x25519_before_the_hybrid` pins that
rule so a rustls change to it is noticed.

Do not hand this provider to a client: it would offer the 1216-byte hybrid key
share first, which changes the ClientHello size and its fingerprint inputs.
Clients keep `default_crypto_provider()` until that change is made on purpose,
with the JA4 test (`crates/warrenguard-tls/tests/ja4_fingerprint.rs`) re-run.

## Verification

`crates/warrenguard-tls/tests/hybrid_kx_group.rs`. The independent
implementation in the tests is rustls's aws-lc-rs provider, a dev-dependency
only:

- handshakes in both directions against the aws-lc-rs hybrid, in memory, and
  one over QUIC on loopback with a client that offers nothing but the hybrid;
- the byte order of shares and secret, checked against the aws-lc-rs `MLKEM768`
  and `X25519` component groups combined by hand (RFC 10024 publishes no
  known-answer vectors);
- malformed client and server shares, the modulus check and the low-order
  point;
- an `#[ignore]`d live test: a client offering only this group completes a
  handshake with `api.beta.warrenbrowse.com:443` (Caddy, Go `crypto/tls`), or
  the host named by `WARRENGUARD_PQ_TLS_LIVE_HOST`. Passed on 2026-12-05.

Measured by hand on 2026-12-05: OpenSSL 4.1.0 `s_client -tls1_3 -groups
X25519MLKEM768` (and `X25519MLKEM768:X25519`) negotiates `X25519MLKEM768`
against a rustls TCP server built with `exit_server_crypto_provider()`;
`-groups X25519` negotiates `X25519`. The test binary cross-built for
`x86_64-unknown-linux-musl` (cargo-zigbuild) passes in full, live test
included, in an Alpine amd64 container.

After an exit runs it, the check from outside is the one that fails today:

```
openssl s_client -connect <exit-cover-name>:443 -tls1_3 -groups X25519MLKEM768
openssl s_client -quic -alpn h3 -connect <exit-cover-name>:443 -groups X25519MLKEM768
```

## Why not the aws-lc-rs provider

The `pq` feature (`pq_crypto_provider()`) gets the same group from aws-lc-rs,
which builds `aws-lc-sys` (C and assembly) on every target. Measured on
2026-12-05, a stripped static `x86_64-unknown-linux-musl` binary driving the
server groups weighed 1,854,448 bytes with the ring default, 1,918,672 with this
group (+64 KB), and 4,064,064 with aws-lc-rs added (+2.2 MB). An exit built
with `pq-hpke` already links `ml-kem` and `x25519-dalek`, so its own delta should
be smaller; that was not measured. Both
built with cargo-zigbuild; the fleet build uses `musl-gcc` on Linux, which was
not tried for aws-lc-rs. The pure-Rust group also reaches Android, Windows and
iOS clients without a new native build dependency when clients adopt it.
