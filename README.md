<p align="center">
  <img src=".github/warren-logo.svg" alt="Warren" width="130"/>
</p>

# WarrenGuard

[![CI](https://github.com/WarrenBrowse/warrenguard/actions/workflows/ci.yml/badge.svg)](https://github.com/WarrenBrowse/warrenguard/actions/workflows/ci.yml)

A generic **VPN-over-QUIC engine**: the data-plane building block behind the
[Warren](https://warren.ro) VPN, carved out to stand on its own. Like
WireGuard's kernel module, it is the reusable primitive; a deployer brings their
own control-plane (admission, accounting, discovery) on top.

Licensed **AGPL-3.0-or-later**.

## What it is

- A raw-public-key (RFC 7250) TLS 1.3 handshake over QUIC: the exit identity is
  SNI-pinned; the client authenticates in-band (no TLS client certificate, to
  avoid an active-probing tell).
- An RFC 9221 datagram tunnel plane (`10.66.0.0/16`), single- and multi-hop.
- HPKE-sealed multi-hop sessions (a blind relay between client and exit).
- DAITA traffic-analysis defenses tied to the QUIC datagram pump.
- Cross-OS TUN, NAT-PMP port-forwarding, an OS killswitch, an eDNS proxy.
- The Warren obfuscation profile (Initial-packet split, padded first datagram).

## Prerequisites

- **Rust 1.89** (pinned by `rust-toolchain.toml`; rustup installs it
  automatically). The toolchain file pre-declares the `x86_64-unknown-linux-gnu`
  and `aarch64-apple-darwin` targets; on any other host add yours with
  `rustup target add <triple>`.
- **git** on the first build: the quinn fork is a published git dependency
  ([`WarrenBrowse/warren-quinn`](https://github.com/WarrenBrowse/warren-quinn))
  that cargo fetches over HTTPS.

It depends on a pinned **quinn fork** (GSO transmit constants, the obfuscation
knobs, socket-buffer sizing, an Apple fast datapath), published as the
standalone [`warren-quinn`](https://github.com/WarrenBrowse/warren-quinn) repo
and consumed as a git dependency pinned by tag in the root `Cargo.toml` (the
crates are renamed `warren-quinn`/`-proto`/`-udp` but keep the lib names
`quinn`/`quinn_proto`/`quinn_udp`, so `use quinn` is unchanged). Nothing to
reassemble: cargo fetches it on the first build.

```sh
cargo build --workspace
```

The `vectors/` directory is a git submodule
([`WarrenBrowse/warren-vectors`](https://github.com/WarrenBrowse/warren-vectors)):
the golden wire-format vectors shared with the sibling Warren SDKs. The
workspace builds without it. The conformance tests read it at runtime, so fetch
it (`git clone --recursive`, or `git submodule update --init`) before running
the full test suite.

## Reference CLI

`warrenguard` (crate `warrenguard-cli`) drives the engine as a standalone tool,
no backend in the path:

```sh
warrenguard keygen                          # node key (seed + ed25519 pubkey)
warrenguard serve --seed-file /path/exit.seed \
      --multihop-exit-id <32-hex>           # exit, loopback bind, open admission
warrenguard masque-forward --proxy host:443 \
      --credential-file /path/token         # forward local TCP/UDP over HTTP/3
```

`serve` admits every peer that completes the handshake: this CLI carries no
allowlist and no token admission. It therefore binds loopback by default, and a
reachable `--listen` requires the explicit `--allow-open-exit`. Both secrets are
taken from a protected file: a value in the process arguments is readable by
every local account through `ps`.

The CLI covers the handshake and the tunnel session: it is enough to stand up an
exit and to prove a client can reach it. It deliberately stops there, and does
**not** attach the tunnel to the host's network stack.

Anything that mutates privileged system state stays out of the reference CLI and
is wired by the deployer's own binary, which owns the elevation model and the
teardown policy:

| Engine crate | Exercised by the CLI | Wired by the deployer |
|---|---|---|
| wire, identity, tls, transport, pump, server, relay, multihop | yes | |
| `warrenguard-tun-device` (TUN interface) | | yes |
| `warrenguard-route-split` (default-route split) | | yes |
| `warrenguard-killswitch-os` (OS firewall killswitch) | | yes |
| `warrenguard-daita` (traffic-analysis defenses) | | yes (opt-in) |
| `warrenguard-natpmp-client` (port forwarding) | | yes |
| `warrenguard-natpmp-consent` (source-stable mappings for local sockets) | | yes (opt-in) |

## Layout

- `crates/warrenguard-*`: the engine crates (wire, identity, multihop, daita,
  tls, transport, pump, server, relay, tun, natpmp, killswitch, eDNS, ...).
- `vectors/`: the golden-vector submodule shared with the sibling Warren SDKs.
- The QUIC fork lives in its own repo, `WarrenBrowse/warren-quinn`, pinned by
  tag as a git dependency in the root `Cargo.toml` (no vendored tree here).

## Genericity

The engine carries no product policy. Warren-specific defaults a deployer
overrides (not bugs): the obfuscation SNI suffix, the eDNS default upstream, and
"subscription"-worded auth-rejection strings. The Warren product adds its
account/subscription admission by implementing the engine's authorizer in its
own backend, never by patching the engine.

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) covers the contribution bar, the build and
test workflow, and the review expectations. Report vulnerabilities privately
per [SECURITY.md](SECURITY.md), never in a public issue.
