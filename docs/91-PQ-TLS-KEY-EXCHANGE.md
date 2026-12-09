# Post-quantum TLS key exchange (`X25519MLKEM768`)

Status (2026-12-08): the engine provides a pure-Rust `X25519MLKEM768` group, an
exit server provider that accepts it (exits pass it to their TLS servers since
warren-core `de096eba`), and, since this revision, a client list that offers it
first: every engine client built on `default_crypto_provider()` sends the hybrid
key share beside an `X25519` one. A client can require the hybrid with
`KxFloor::Hybrid`, off by default (section "Clients").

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
one when the server picks `X25519`. The engine's client list does exactly that
(section "Clients").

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

Clients take `default_crypto_provider()`, whose list is shorter (section
"Clients"). The relay's inbound server and the `warrenguard serve` multi-hop
endpoint take this provider too, so they keep every classical group they
accepted before and add the hybrid.

## Clients

```rust
warrenguard_tls::default_crypto_provider() // ring, CLIENT_KX_GROUPS
warrenguard_tls::CLIENT_KX_GROUPS          // [X25519MLKEM768, X25519]
warrenguard_tls::pq_crypto_provider()      // feature `pq`: same list, aws-lc-rs
```

Every engine client builds its rustls config from `default_crypto_provider()`:
the QUIC dial to the entry relay (RPK and X.509 modes), the outer cover TLS of
the TCP carrier, the relay's dial to an exit, the MASQUE client. The list is
pinned in code (rustls 0.23.48 would otherwise put `secp384r1` first) and the
`pq` provider takes the same list from aws-lc-rs; the test
`kx_list_is_identical_under_both_providers` (run in CI with `--features pq`)
holds them equal.

On the wire, read back from a captured Initial
(`client_hello_offers_hybrid_then_x25519`): `supported_groups` is
`[0x11ec, 0x001d]` and `key_share` carries a 1216-byte hybrid share then a
32-byte `X25519` share, the `X25519` half of the hybrid one sent again on its own
(rustls `hybrid_component`), the shape Chrome sends since version 131. An exit
that accepts the hybrid takes it in one round trip; an exit built before it
takes the `X25519` share, also in one round trip, at the security every client
had before.

### Fingerprint

`crates/warrenguard-tls/tests/ja4_fingerprint.rs` stays green with both pinned
strings unchanged (RPK `q13d0312h3_55b375c5d22e_28e663e2d6d5`, WebPKI
`q13d0311h3_55b375c5d22e_387675cfb458`), run on 2026-12-08: JA4 hashes cipher
suites, extension types and signature algorithms, and the change adds no
extension. What changes is the ClientHello length, which now spans two Initial
datagrams on its own, as a browser's does. The forced Initial fragmentation
still splits it validly (`initial_still_splits_with_the_hybrid_key_share` in
`warrenguard-relay`): the first Initial carries at most the 64-byte first
fragment and no SNI, every datagram decrypts, and the flight reassembles into
the ClientHello with both key shares.

### The floor

```rust
warrenguard_tls::KxFloor            // Classical (default) | Hybrid
warrenguard_tls::negotiated_kx_group(&quinn::Connection) -> Option<NamedGroup>
warrenguard_tls::enforce_kx_floor(&quinn::Connection, KxFloor) // for a client that dials QUIC itself
SupervisorConfig::min_tls_kx        // warrenguard-transport
MultiHopClient::tls_kx_group()      // the group of a live session, for a status line
```

A rustls server follows the client's group order, so an exit cannot impose the
hybrid; the client is the one place it can be required. After every dial the
supervisor reads the group the handshake settled on (QUIC exposes it through
the warren-quinn fork's `HandshakeData::negotiated_key_exchange_group`, fork
delta 12, readable in every build since `v0.11.19-fork.19`). Under
`KxFloor::Hybrid` a connection that settled on a classical group is closed by
the client before anything is sent over it, and the dial fails with
`MultiHopError::TlsKeyExchangeBelowFloor`, whose verdict is
`Fatal(FatalCause::ExitUpdateRequired)`: a custom exit, whose build its owner
chooses, is refused with a reason the app renders as an update of that exit.

The floor is a retirement step: it is set per environment by the consumer, once
the exits' handshake counter shows every exit of that environment negotiating
the hybrid. `KxFloor::default()` is `Classical` and admits any group. The
refusal ends the run at the first node instead of reselecting: with the floor
on, every fleet node already negotiates the hybrid, so the node that does not
is a custom exit, and no other target stands in for it. A bonded secondary
dial does not retry it either.

There is no key-exchange fallback on the tunnel. A handshake that fails with
the hybrid offered falls down the transport ladder (QUIC, then the TCP
carrier), and the carrier's cover TLS offers the same list
(`the_carrier_offers_the_same_key_exchange_as_the_quic_dial`); nothing redials
with a classical-only offer.

### HTTPS builders

```rust
warrenguard_tls::https_client_config(roots, alpns)             // a server Warren runs
warrenguard_tls::third_party_https_client_config(roots, alpns) // a third party's server
```

A list is set by who holds the other end. `https_client_config` is for the API
and its fallback hosts: TLS 1.3, `CLIENT_KX_GROUPS`, no session resumption (a
ticket would let a server link a client's connections across time and
addresses), SNI on (a caller dialing without it sets `enable_sni` on the
result). `third_party_https_client_config` is for a tax authority, a VAT
registry or a payment provider: the hybrid, then `secp384r1`, `X25519` and
`secp256r1` (`THIRD_PARTY_KX_GROUPS`), the protocol versions the rustls build
supports, resumption at the rustls default. Tests: `tests/https_builders.rs`
(a local server with the Warren edges' set negotiates the hybrid, a server
limited to the NIST curves is reached by the third-party builder with
`secp384r1` and refused by the Warren one).

### Cost

Measured in process on 2026-12-09 (Apple Silicon, release build,
`tests/handshake_cost.rs`, run with `--release -- --ignored --nocapture`). The
server is `exit_server_crypto_provider()` in both rows; "before" is a client on
the ring default list (`X25519`, `secp256r1`, `secp384r1`), "after" is
`default_crypto_provider()`.

| | before | after |
|---|---|---|
| ClientHello record | 233 B | 1451 B |
| first QUIC flight | 1 datagram, 1200 B | 2 datagrams, 2400 B |
| in-memory TLS 1.3 handshake, both sides, median of 400 | 234 us | 399 us |
| loopback QUIC handshake, median of 60 | 0.91 ms | 1.51 ms |

The hybrid costs about 0.17 ms of CPU per handshake for both ends together
and one more Initial datagram. It changes the handshake only: the cipher
suites, and so the packet protection of every datagram after it, are the ring
defaults they were, so the data plane is unchanged. The test asserts the
ClientHello grows by at least the 1184-byte ML-KEM key, so a list that silently
lost the hybrid fails it.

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
  the host named by `WARRENGUARD_PQ_TLS_LIVE_HOST`. Passed on 2026-12-05;
- two `#[ignore]`d live tests against an exit by address
  (`WARRENGUARD_PQ_TLS_LIVE_EXIT=ip:port`, required), over TCP and over QUIC,
  with a client offering only the hybrid and reading the negotiated group
  back: `live_exit_tcp_negotiates_the_hybrid_with_a_hybrid_only_client` and
  `live_exit_quic_negotiates_the_hybrid_with_a_hybrid_only_client`. Both
  passed on 2026-12-09 against two staging exits, and the api.beta test passed
  the same day. The TCP test offers `http/1.1`, the one ALPN the exit's
  carrier acceptor serves.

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
