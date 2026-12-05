# X-Wing hybrid post-quantum multihop HPKE seal (`/v2`)

Status (checked 2026-12-05): live on the Warren beta fleet. The `pq-hpke`
cargo feature stays off by default in this engine, so a generic deployer opts
in; every Warren exit is built with it (warren-core
`scripts/build-exit.sh` passes `--features pq-hpke`, and section 6 of this
repo's `CLAUDE.md` requires it), and the 6 beta exits all publish a signed
1184-byte ML-KEM-768 key (measured: `GET
https://api.beta.warrenbrowse.com/v1/multihop/directory`,
`nodes[*].exit.exit_mlkem768_pubkey`, 2368 hex characters each). The seal was
real-exit validated on 2026-07-17 (warren-core
`docs/90-PQ-HPKE-ROLLOUT-STATUS.md`).

A client seals `/v2` whenever the exit publishes that key. What it does when
the key is missing depends on the client's seal floor, a `KemSuite`
(`SupervisorConfig::min_suite`, which replaced the boolean `require_pq`; the
lines below name each client's setting under either spelling):

- desktop app: refuses the exit by default (`QuantumResistantState` defaults to
  `On`, warren-app `mullvad-types/src/wireguard.rs`, read in
  `mullvad-daemon/src/tunnel.rs`);
- iOS: refuses by default, but falls back to `/v1` when its settings store
  cannot be read (warren-app `ios/PacketTunnelCore/Actor/WarrenQuinnActor.swift`);
- Android, and every client built on the Rust SDK: `require_pq: false`, so
  `/v2` is preferred and `/v1` is the fallback (warren-app
  `warren-jni/src/tunnel.rs`, warren-sdk-rs
  `crates/warren-transport/src/multihop.rs`).

The per-client lines above are a snapshot; the authority for client
convergence is warren-core `docs/48-MIGRATION-STATUS.md`. The classical X25519
`/v1` seal is unchanged and every exit accepts it until its operator raises
the exit's seal floor (next section).
The TLS layer under the seal has its own post-quantum key exchange:
`91-PQ-TLS-KEY-EXCHANGE.md`.

## What this adds

A hybrid post-quantum KEM in the client-to-exit HPKE layer
(`warrenguard-multihop`), so a harvest-now-decrypt-later adversary who later
builds a quantum computer cannot recover past tunnel payloads. The hybrid is
**X-Wing** (draft-connolly-cfrg-xwing-kem): X25519 + ML-KEM-768, combined with
the exact X-Wing SHA3-256 combiner, never a XOR of the component secrets.

Hybrid, not replacement: security is at least that of the classical X25519 path
even if ML-KEM is later broken, because the combiner binds both shared secrets.

## The combiner (security-critical, frozen)

```
ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
XWingLabel = 5c 2e 2f 2f 5e 5c   (the 6 bytes "\.//^\", hashed LAST)
```

- `ss_M` (32) ML-KEM-768 shared secret, `ss_X` (32) X25519 raw DH output,
  `ct_X` (32) X25519 ephemeral public, `pk_X` (32) recipient static X25519
  public. Label last.
- X-Wing ciphertext = `ct_M (1088) || ct_X (32)` = 1120 bytes.

Implementation: `crates/warrenguard-multihop/src/xwing.rs`
(`xwing_combiner`, `xwing_encapsulate`, `xwing_decapsulate`). Component crypto:
`ml-kem` 0.2 (FIPS 203), `x25519-dalek` 2, `sha3` 0.10; all optional, gated by
`pq-hpke`.

Deployment note: X-Wing's native keygen derives both component keys from one
seed. Warren instead uses INDEPENDENT component keys, the exit's existing
long-lived `exit_x25519_multihop_pubkey` as `pk_X` and a separately generated
ML-KEM-768 key. Only the security-critical combiner + KEM ops are shared with
X-Wing; the single-seed keygen is a storage convenience the protocol does not
need, and the X-Wing security argument holds for independent component keys.

## Wire `/v2` (versioned, `/v1` frozen and unchanged)

- Frame: `WarrenMultihopFrameV2` (`wire_format_v2.rs`), version byte `0x02`.
  Same fields as `/v1` plus ONE: `pq_ct` (the ML-KEM ciphertext `ct_M`). The
  classical `encapsulated_key` field keeps its 32-byte position and role (it
  carries `ct_X`), so that portion of the wire is byte-shaped identically to
  `/v1`. A `/v1` decoder rejects `0x02`; a `/v2` decoder rejects `0x01`.
- Session: `PqClientSession` / `PqExitSession` (`pq_session.rs`) mirror the
  classical sessions one-for-one (forward/reverse direction tags, rekey overlap
  window, caller-owned anti-replay seq). Key schedule is HKDF-SHA256 over the
  X-Wing shared secret (salt `WARREN_PQ_HPKE_SALT_V2`, per-packet info prefixed
  by `WARREN_PQ_HPKE_AAD_V2`), then ChaCha20-Poly1305 with an all-zero nonce
  (safe: unique key per `(epoch, seq)`). Domain-separated from `/v1`.
- Descriptor: `ExitDescriptorSigned` gains an optional
  `exit_mlkem768_pubkey: Option<Vec<u8>>` (1184 B), covered by a NEW signing
  context `WARREN_PKI_OPERATIONAL_EXIT_PQ_V1` over
  `context || exit_id || x25519 || dns_disabled_byte || mlkem768_ek`
  (`exit_descriptor_signing_payload_pq`, `verify_exit_descriptor_pq`). The field
  is skipped when `None`, so a classical descriptor serializes byte-identically.

## Negotiation and anti-downgrade

The suites are the `KemSuite` registry of `warrenguard-suite` (`0x0001`
DHKEM(X25519, HKDF-SHA256), the `/v1` seal; `0x0002` X-Wing, the `/v2` seal;
`0x0003` reserved), frozen by `vectors/kem_suite_v1.json`. A client seals with
the strongest suite the exit offers at or above its floor `min_suite`
(`KemSuite::default()` is X-Wing).
`negotiate_seal_suite(op_pubkey, descriptor, min_suite)`:

- Decision is driven ONLY by the operational signature over the ML-KEM key
  (`verify_exit_descriptor_pq`), never by an unauthenticated wire bit. A
  middlebox that strips the ML-KEM key from the descriptor invalidates the
  signature.
- Descriptor carries a valid signed ML-KEM key -> `XWing768` at either floor
  (use the hybrid seal, set the `PQ_HPKE` wire feature bit,
  `warrenguard_wire::features::PQ_HPKE` = `1 << 4`).
- No valid signed ML-KEM key and an `XWing768` floor -> `Err(PqDowngrade)`: the
  dial is REFUSED (a post-quantum floor is never silently downgraded to
  classical). The supervisor's twin of this refusal is
  `MultiHopError::PostQuantumUnavailable`, which a build without `pq-hpke`
  also returns under an `XWing768` floor.
- No valid signed ML-KEM key and a `Dhkem` floor -> `Dhkem`.

## The exit's seal floor and its counter

`ExitTerminateCtx::with_min_seal_suite(KemSuite)` sets the weakest suite a
setup may be sealed with. The default, `KemSuite::Dhkem`, accepts `/v1` as
every exit always has. At `KemSuite::XWing768` a `/v1` setup is refused right
after its frame opens, before freshness and admission, through the sealed
rejection path: the sealed detail, then the single opaque close
`WARREN_MH_REJECTED`, so the relay learns nothing new. A dated request gets
`SetupRefused` with code 4 (`SetupRefusalCode::SealSuiteBelowFloor`, frozen
by `vectors/kem_suite_v1.json`), which a client maps to
`RejectionReason::SealSuiteBelowFloor`: fatal with `FatalCause::UpdateRequired`
in a build without `pq-hpke`, which can seal nothing stronger, and a reselect
in a build with it, which sealed classically only because the descriptor it
held for that exit carried no ML-KEM key. Under an `XWing768` floor, a build
without `pq-hpke` fails every dial with `PostQuantumUnavailable`, which is
fatal with `FatalCause::UpdateRequired` too, rather than a reselect loop.
A legacy undated request gets the plain refusal
it already reads (`Rejected`, `TokenRejected` or `RouteRejected`), never a
variant it predates. A floor above `Dhkem` refuses every setup on an exit that
does not terminate `/v2` (no `pq-hpke` feature, or no X-Wing secret attached).

Every opened setup is counted, node-wide and with no client label, in
`warren_exit_setup_seal_total{suite, result}`
(`metrics::setup_seal_snapshot().by_suite_and_result()`), `suite` the registry
text id and `result` `accepted` or `below_floor`. The series
`{suite="hpke_x25519_sha256_chacha20poly1305", result="accepted"}` is the
number of classical setups the floor would refuse: it says when the floor can
be raised.

## No new steady-state tell

`pq_ct` (1088 B) is required only on the setup / rekey frame that establishes an
epoch. On steady-state data frames it is empty: the ML-KEM ciphertext is not
re-sent per datagram (the receiver holds the epoch session), so data-plane frame
size matches `/v1` plus the postcard length prefix, and `encapsulated_key`
(`ct_X`, 32 B) is still carried every frame exactly as `/v1` does.

## Tests, KATs, golden vectors

- KATs (`tests/xwing_kat.rs`, `--features pq-hpke`):
  - `official_xwing_draft_vectors`: replays the 3 official
    draft-connolly-cfrg-xwing-kem vectors
    (`tests/xwing_test_vectors.json`, from
    `dconnolly/draft-connolly-cfrg-xwing-kem/spec/test-vectors.json`) end-to-end
    through the production combiner + KEM: keygen -> encaps -> decaps, asserting
    `pk`, `ct`, `ss` byte-for-byte.
  - `combiner_matches_independent_sha3_256`: the combiner byte layout is
    cross-checked against Python `hashlib.sha3_256` values (catches a
    label-first / XOR / reordered transcript mistake).
- Frozen engine vectors (`tests/pq_hpke_vectors_v2.rs` +
  `tests/pq_hpke_vectors_v2.json`, generated by
  `examples/gen_pq_hpke_vectors_v2.rs`): forward setup frame, reverse reply
  frame, and the signed PQ descriptor, all pinned byte-for-byte.
- Session + descriptor unit tests: round-trip, cross-direction rejection, tamper
  rejection, exit-id mismatch, rekey overlap, anti-downgrade, context
  separation, JSON byte-compat.
- Shared `warren-vectors` (for the six SDKs): `xwing_kem.json`,
  `pq_hpke_seal_v2.json`, `multihop_frame_v2.json`.

Secret hygiene: `XWingSharedSecret` and the ML-KEM decapsulation key are
zeroize-on-drop; per-packet keys and the encaps randomness are zeroized after
use; no secret-bearing type derives `Debug`.

Per-epoch key: a session does not keep the X-Wing shared secret. When an epoch
is established (session creation on either side, and each client rekey) it runs
`PRK = HKDF-Extract(WARREN_PQ_HPKE_SALT_V2, ss)` once, keeps `PRK` in
`EpochPrk` (zeroize-on-drop, no `Clone`, no `Debug`) in place of `ss`, and
derives each per-packet key by `HKDF-Expand(PRK, info)` alone, which takes the
SHA-256 work per packet from 8 block compressions to 4. HKDF-Extract is a
deterministic function of the salt and `ss`, both constant for the epoch, so
caching its output changes no key and no wire byte (the oracle tests in
`pq_session.rs` and the `/v2` vectors pin this). `PRK` replaces `ss` for
exactly the lifetime `ss` had and nothing else ever read `ss`, so the session
holds one secret per epoch, zeroized when the epoch is dropped or pruned. The
per-epoch forward secrecy is therefore unchanged: a rekey moves the old `PRK`
into the overlap slot and the prune drops it, as both did with the old `ss`.

What is not zeroized: the `hkdf` crate's HMAC states. The PRK-keyed `Hkdf`
built at the extract, and the one built from `PRK` for every per-packet expand,
are dropped without zeroizing and leave key-equivalent HMAC midstates on the
stack until later calls overwrite them; so do the moves of `EpochPrk` itself.
This is short-lived stack residue, and the code before the per-epoch key left
the same residue, from a full HKDF on every packet. For that reason the keyed
`Hkdf` is rebuilt per packet rather than cached in the session: cached, its
midstate would stay in memory, unzeroized, for the whole epoch. Cache it only
with an HMAC whose state zeroizes on drop.

## The relay is version-agnostic: it routes and loads `/v2` (and PQ)

The relay (`crates/warrenguard-relay`) never decrypts the HPKE payload and
never reads the richer attestations `/v2` or PQ add (the `dns_disabled` bit,
the ML-KEM key); it only needs the cleartext `exit_id` and proof that the
operational key vouches for an exit pool entry. Neither of those needs are
version-specific, so the relay stays blind on purpose:

- **Descriptor loading**: `RelayConfig::validate` verifies each exit
  descriptor with a version-agnostic cascade (`verify_exit_descriptor_pq`,
  then `verify_exit_descriptor_v2`, then the legacy `verify_exit_descriptor`
  `/v1` context). A pool can therefore mix `/v1`, `/v2`, and PQ-signed
  entries during a rolling fleet upgrade instead of requiring every
  descriptor to be re-signed under one context at once.
- **Setup-frame dispatch**: `session::read_dispatch_frame` and
  `read_dispatch_frame_or_unauth` decode the routing `exit_id` by trying
  `/v1` (`WarrenMultihopFrame`) first, then `/v2`
  (`WarrenMultihopFrameV2`, the post-quantum X-Wing seal) on `/v1` decode
  failure. Both frames carry `exit_id` at the same wire position, and each
  decoder's version-byte check rejects the other's frame, so the cascade
  cannot misroute a `/v1` frame as `/v2` or vice versa.

This holds end to end: `tests/exit_id_extraction.rs` and
`tests/multihop_v2_e2e.rs` drive a real `RelayServer` with a `/v2` PQ setup
frame and assert it routes to the matching exit exactly like a `/v1` frame
would. The `WarrenMultihopFrameV2` type, its decoder, and the PQ session code
above are fully implemented and tested in `warrenguard-multihop`, and the
relay's routing and descriptor-loading of `/v2` is wired up to match.

## Live validation (GATED, operator-run, not yet executed)

Prerequisite: a test exit that publishes a `/v2` PQ descriptor (a signed
`exit_mlkem768_pubkey`) and runs a `pq-hpke`-enabled build.

1. Build a `pq-hpke` client and exit. Point the client at the test exit with
   an `XWing768` floor.
2. Confirm negotiation: the client verifies the signed ML-KEM key
   (`negotiate_seal_suite` -> `XWing768`), sets `PQ_HPKE`, and the setup
   exchange completes over the `/v2` hybrid seal. Confirm an `XWing768` floor
   REFUSES a classical-only descriptor (`PqDowngrade`).
3. Datapath: push real traffic; confirm no plaintext regression and that
   steady-state data frames carry an empty `pq_ct` (no per-packet ML-KEM bloat).
4. No new tell: re-pin the QUIC/TLS JA4 of the PQ session and diff against the
   classical baseline. Expectation: UNCHANGED, since PQ_HPKE lives in the HPKE
   payload inside the tunnel, not the TLS handshake (post-quantum key exchange
   at the TLS layer is a separate, independent concern). The only size delta is
   the one-time larger setup frame (ML-KEM ct); verify the data-plane frame-size
   distribution is unchanged.
5. Record the bench and the JA4 diff before flipping any default.

