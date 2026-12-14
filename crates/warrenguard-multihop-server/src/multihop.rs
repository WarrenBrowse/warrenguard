//! Multihop termination on the exit side.
//!
//! When `warren-exit` runs with `--multihop`, each QUIC datagram it
//! receives is a [`WarrenMultihopFrame`] sealed by a [`ClientSession`]
//! on the user's laptop, forwarded transparently through a
//! `warren-relay`, and delivered to the exit's QUIC server. The exit
//! must:
//!
//! 1. Decode the cleartext header (`exit_id`, `epoch`, `seq`,
//!    `encapsulated_key`).
//! 2. Drive an [`ExitSession`] keyed on `encapsulated_key` (one per
//!    rekey epoch on a given physical QUIC connection).
//! 3. AEAD-open the ciphertext using the per-packet exporter key
//!    (cf. `warren-multihop`'s session module docs).
//! 4. Process the recovered IP packet: [`serve_multihop_echo`] seals the
//!    plaintext straight back to the client through the
//!    reverse-direction HPKE export info (end-to-end loopback tests
//!    without a TUN), while [`serve_multihop_with_tun_and_daita`] bridges it
//!    onto the exit TUN device (the production path).
//!
//! Privacy contract: no per-client identifier is logged from this
//! module. The only structured fields emitted are session counters and
//! the local bind address.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use parking_lot::Mutex;
use quinn::{Connection, DatagramClass, Endpoint, SendDatagramError, SendStream, VarInt};
use sha2::Sha256;
use thiserror::Error;
use tokio::sync::watch;
use warrenguard_daita::daita::{DaitaEvent, DaitaState};
use warrenguard_multihop::{
    EncapsulatedKeyBytes, ExitId, ExitSession, KemSuite, MULTIHOP_FRAME_MAX_OVERHEAD,
    MultihopError, ROUTE_SERIAL_LEN, ReplayWindow, RouteBlob, WARREN_MH_DRAINING,
    WARREN_MH_LEASE_EXPIRED, WARREN_MH_REJECTED, WarrenControlMessage, WarrenKemPrivateKey,
    WarrenKemPublicKey, WarrenMultihopFrame, decode_frame, encode_control, encode_frame,
    test_support::pubkey_to_bytes,
};
#[cfg(feature = "pq-hpke")]
use warrenguard_multihop::{
    MULTIHOP_FRAME_V2_DATA_MAX_OVERHEAD, PqExitSession, WarrenMultihopFrameV2,
    XWingRecipientSecretKey, decode_frame_v2, encode_frame_v2,
};
use warrenguard_pump::DAITA_DUMMY_FIRST_BYTE;
use warrenguard_ratelimit::{RateOverride, RatePolicyHandle, RateSpec};
use warrenguard_server::{
    AllowlistHandle, RouteAdmission, RouteAdmitter, SessionTokenAdmitter, TOKEN_SERIAL_LEN,
    WalletAdmission, WalletSession, WalletSessionGate,
};
use warrenguard_transport_core::PacketDevice;
use warrenguard_transport_core::ip_parse::TunnelPool;
use warrenguard_wire::WarrenPubkey;

use crate::datapath::{
    DOWNLINK_CHANNEL_BOUND, DaitaSink, FLOW_TABLE_CAP_PER_IP, FlowNoter, PoolGate, RateLimited,
    ReflectionGate, RxReport, SpoofGate, TunWrite, TunWriter, TxReport, UplinkKind,
    canonical_flow_key, clamp_uplink_syn, classify_uplink, dst_ipv4, next_sealable, send_sealed,
    src_ipv4,
};
use crate::ip_pool::{ConnId, IpAllocator, IpAllocatorV6, SessionIntent, SessionIntentV6};
use crate::metrics::{EvictReason, SetupAdmission};

mod binding;
mod lease;
mod route;
mod seal_keys;
mod seal_rotation;
mod wallet;

pub use binding::{LegacySetupPolicy, SessionBindingPolicy};
pub use lease::StaleLease;
use seal_keys::ClassicalSealKeys;
pub use seal_keys::PreviousSealKeys;
pub use seal_rotation::{
    RotatingSealSet, SEAL_ROTATION_SECRET_LEN, SealRotation, SealRotationFileError,
};

/// Retain anti-replay windows for at most this many recent epochs. Rekeys are
/// infrequent, so a handful covers every in-flight frame around an epoch
/// boundary while bounding memory against a client that forces many rekeys.
const REPLAY_EPOCHS_KEPT: usize = 4;

/// Per-epoch anti-replay tracker for the exit receive path.
///
/// A multi-hop frame is authenticated by [`ExitSession::open`] with a
/// deterministic per-`(epoch, seq)` key, so a cryptographically blind or
/// compromised relay can replay a captured sealed frame on a fresh connection
/// and the exit would decrypt and re-inject it onto the internet. This tracks
/// accepted `(epoch, seq)` pairs in a sliding [`ReplayWindow`] per epoch and
/// rejects duplicates before the plaintext reaches the TUN. The number of
/// retained epochs is bounded ([`REPLAY_EPOCHS_KEPT`]).
#[derive(Debug, Default)]
struct EpochReplayWindows {
    windows: std::collections::HashMap<u32, ReplayWindow>,
}

impl EpochReplayWindows {
    /// Record `(epoch, seq)`; returns `Err(MultihopError::Replay)` if it was
    /// already seen, or has fallen below the active window for its epoch.
    fn check_and_record(&mut self, seq: u64, epoch: u32) -> Result<(), MultihopError> {
        self.windows
            .entry(epoch)
            .or_default()
            .check_and_record(seq, epoch)?;
        // Bound memory: keep only the most recent epochs. Evicting the oldest
        // epoch means an ancient replay (>= REPLAY_EPOCHS_KEPT rekeys old) could
        // be re-accepted, which is harmless: the client has long moved on.
        while self.windows.len() > REPLAY_EPOCHS_KEPT {
            if let Some(&oldest) = self.windows.keys().min() {
                self.windows.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(())
    }
}

/// IP-nego configuration carried alongside each accepted
/// connection. Holds the host IP that was popped off the
/// [`crate::ip_pool::IpAllocator`] for this connection plus the subnet
/// parameters that the [`WarrenControlMessage::IpAssign`] needs.
#[derive(Debug, Clone, Copy)]
struct IpAssignSpec {
    assigned: Ipv4Addr,
    gateway: Ipv4Addr,
    prefix_len: u8,
    /// Dual-stack: the IPv6 allocated for this conn, set only when the
    /// client asked for v6 (`IpRequest { wants_ipv6: true }`) AND the exit
    /// has a v6 allocator. `None` keeps the conn IPv4-only; the *presence*
    /// of `ipv6` in the reply is the capability echo, so a client that
    /// asked for v6 but got `None` surfaces the gap instead of silently
    /// degrading.
    assigned_v6: Option<Ipv6Addr>,
    gateway_v6: Option<Ipv6Addr>,
    prefix_len_v6: u8,
}

impl IpAssignSpec {
    /// `daita_spec` is injected here rather than stored on the spec: the
    /// spec stays `Copy` (a `DaitaConfig` is not), and the grant is decided
    /// where the reply is built, from the client's `wants_daita` and the
    /// machine this connection actually runs.
    fn into_control_message(
        self,
        daita_spec: Option<warrenguard_wire::DaitaConfig>,
    ) -> WarrenControlMessage {
        WarrenControlMessage::IpAssign {
            ipv4: self.assigned.octets(),
            prefix_len: self.prefix_len,
            gateway_ipv4: self.gateway.octets(),
            ipv6: self.assigned_v6.map(|a| a.octets()),
            prefix_len_v6: self.prefix_len_v6,
            gateway_ipv6: self.gateway_v6.map(|g| g.octets()),
            daita_spec,
        }
    }
}

/// Lazy allocation helper, called inside the rx-side loop on the FIRST
/// successfully-opened plaintext. `sticky_pubkey` is the value the sticky
/// allocator keys on across reconnects: the client's account pubkey for a v6
/// `IpRequest`, or the admitted token serial (pubkey-shaped) for a v7
/// `IpRequestV7`; `None` = a regular IP packet as the first frame (no hint).
/// `wants_ipv6` requests a dual-stack v6 allocation. `prefer_ipv4` is the
/// request's raw session-placement hint (see [`SessionIntent`]): it decides
/// whether a same-key request joins the session holding an address or gets
/// a session-fresh one; hint-less requests keep the historical sharing.
///
/// Returns `None` when the pool is exhausted **and** no sticky binding
/// could be reused. The caller then emits an
/// [`WarrenControlMessage::IpExhausted`] and closes the connection.
fn allocate_on_first_frame(
    ip_allocator: &Mutex<IpAllocator>,
    ip_allocator_v6: Option<&Arc<Mutex<IpAllocatorV6>>>,
    conn_id: ConnId,
    sticky_pubkey: Option<[u8; 32]>,
    wants_ipv6: bool,
    prefer_ipv4: Option<[u8; 4]>,
) -> Option<IpAssignSpec> {
    let pubkey = sticky_pubkey;
    let intent = SessionIntent::from_prefer_ipv4(prefer_ipv4);
    let mut guard = ip_allocator.lock();
    let assigned = match pubkey {
        Some(pk) => guard.allocate_for_pubkey_with_intent(conn_id, pk, intent)?,
        None => guard.allocate(conn_id)?,
    };
    let spec_gateway = guard.gateway();
    let spec_prefix = guard.prefix_len();
    // Same-key siblings sharing the assigned v4 (the session this
    // connection joined); they anchor the v6 placement so both address
    // families land on the same session.
    let siblings: Vec<ConnId> = guard
        .conns_holding(assigned)
        .into_iter()
        .filter(|&c| c != conn_id)
        .collect();
    drop(guard);

    // Allocate an IPv6 only when the client asked for it AND the exit runs
    // a v6 allocator. A v6 allocation failure (practically unreachable on a
    // /64) degrades to v4-only rather than failing the whole conn - the
    // client's firewall keeps native v6 blocked, so this is leak-safe, and
    // the `None` reply surfaces the gap on the client.
    let (assigned_v6, gateway_v6, prefix_len_v6) = if wants_ipv6 {
        match ip_allocator_v6 {
            Some(alloc6) => {
                let mut guard6 = alloc6.lock();
                let v6 = match pubkey {
                    Some(pk) => {
                        // The wire carries no v6 hint: project the v4
                        // placement. A joined session shares its siblings'
                        // interface ID; an independent one gets its own.
                        let intent6 = match intent {
                            SessionIntent::Legacy => SessionIntentV6::Legacy,
                            _ if !siblings.is_empty() => SessionIntentV6::Join(&siblings),
                            _ => SessionIntentV6::Fresh,
                        };
                        guard6.allocate_for_pubkey_with_intent(conn_id, pk, intent6)
                    }
                    None => guard6.allocate(conn_id),
                };
                match v6 {
                    Some(addr) => (Some(addr), Some(guard6.gateway()), 64),
                    None => (None, None, 0),
                }
            }
            None => (None, None, 0),
        }
    } else {
        (None, None, 0)
    };

    Some(IpAssignSpec {
        assigned,
        gateway: spec_gateway,
        prefix_len: spec_prefix,
        assigned_v6,
        gateway_v6,
        prefix_len_v6,
    })
}

/// Three-way strict-mode admission verdict, so the rejection site can tell
/// the client WHY it was refused via the HPKE-sealed control message: an
/// explicit ban (on the signed CRL) surfaces a suspension, everything else
/// surfaces "not authorized" (renew). Permissive mode (no allowlist) always
/// admits. The close code stays opaque either way (anti-oracle); only the
/// sealed detail differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// Authorized: proceed with allocation.
    Admitted,
    /// Refused: the asserted pubkey is on the exit's signed CRL (banned).
    /// Carries the opaque, product-defined reason code the CRL recorded for
    /// this pubkey (`0` = unspecified), sealed to the client so it can
    /// specialize the suspension message. The engine never interprets it.
    Banned(u8),
    /// Refused for any other reason: not allowlisted, subscription expired,
    /// or a missing/invalid proof of possession.
    NotAuthorized,
}

/// H1 exit-side authorization: classify a strict-mode client against the
/// allowlist + CRL, given the account pubkey asserted in its setup control
/// message and the Ed25519 proof of possession (PoP) covering this session's
/// HPKE `encapsulated_key`.
///
/// In permissive/bench mode (`allowlist == None`) every client is admitted.
/// In strict mode the client must assert an allowlisted account pubkey via
/// the `IpRequest` `client_pubkey` field AND prove possession of its private
/// key: `pop_sig` must be a valid signature by `client_pubkey` over
/// `warrenguard_multihop::pop_signing_message(exit_id, encapsulated_key)`.
///
/// SECURITY NOTE: the exit's TLS peer is the relay, not the client, so
/// without the PoP the pubkey would be self-asserted - and account pubkeys
/// are not secret (allowlist snapshots, API headers). The PoP binds the
/// assertion to its `encapsulated_key`, which the client chooses per
/// session, so the signature cannot be lifted onto another setup.
/// Intra-session replay of the setup frame is rejected by the
/// session-scoped anti-replay window; a whole captured frame replayed on a
/// new connection is refused only for a dated setup, by the session binding
/// (see [`SessionBindingPolicy`]), and admitted for a legacy one while the
/// policy accepts those.
/// The signature is verified BEFORE the allowlist lookup so a forged
/// assertion never reaches the authorization data. Do NOT relax the
/// `pop_sig` requirement in strict mode - it is what turns this gate from
/// a declaration into an authentication. The CRL is checked first inside
/// `is_allowed_at`, so a refused-and-CRL'd pubkey is classified
/// [`Admission::Banned`].
/// A route setup request of either route admission version, its locator as
/// the blob the control plane opens.
struct RouteSetupRequest {
    prefer_ipv4: Option<[u8; 4]>,
    wants_ipv6: bool,
    wants_daita: bool,
    locator: RouteBlob,
}

impl RouteSetupRequest {
    fn of(msg: &WarrenControlMessage) -> Option<Self> {
        match msg {
            WarrenControlMessage::IpRequestRoute {
                prefer_ipv4,
                wants_ipv6,
                route_locator,
                wants_daita,
            }
            | WarrenControlMessage::IpRequestRouteDated {
                prefer_ipv4,
                wants_ipv6,
                route_locator,
                wants_daita,
                ..
            } => Some(Self {
                prefer_ipv4: *prefer_ipv4,
                wants_ipv6: *wants_ipv6,
                wants_daita: *wants_daita,
                locator: RouteBlob::V1(*route_locator),
            }),
            WarrenControlMessage::IpRequestRouteV2Dated {
                prefer_ipv4,
                wants_ipv6,
                route_locator,
                wants_daita,
                ..
            } => Some(Self {
                prefer_ipv4: *prefer_ipv4,
                wants_ipv6: *wants_ipv6,
                wants_daita: *wants_daita,
                locator: RouteBlob::V2(route_locator.clone()),
            }),
            _ => None,
        }
    }
}

fn classify_admission(
    allowlist: Option<&AllowlistHandle>,
    control_msg: Option<&WarrenControlMessage>,
    exit_id: &ExitId,
    encapsulated_key: &EncapsulatedKeyBytes,
) -> Admission {
    let Some(allowlist) = allowlist else {
        return Admission::Admitted;
    };
    // Strict mode: no pubkey or no possession proof = no egress. A dated
    // request proves possession under the `/v3` context, which covers its
    // time; a `/v2` signature never verifies there.
    let (pubkey, possession_proven) = match control_msg {
        Some(WarrenControlMessage::IpRequest {
            client_pubkey: Some(pubkey),
            pop_sig: Some(sig),
            ..
        }) => (
            *pubkey,
            warrenguard_multihop::verify_pop(pubkey, exit_id, encapsulated_key, sig),
        ),
        Some(WarrenControlMessage::IpRequestDated {
            client_pubkey: Some(pubkey),
            pop_sig: Some(sig),
            client_unix_secs,
            ..
        }) => (
            *pubkey,
            warrenguard_multihop::verify_pop_v3(
                pubkey,
                exit_id,
                encapsulated_key,
                *client_unix_secs,
                sig,
            ),
        ),
        _ => return Admission::NotAuthorized,
    };
    if !possession_proven {
        return Admission::NotAuthorized;
    }
    let wpk = WarrenPubkey::from_bytes(pubkey);
    if allowlist.is_allowed_at(&wpk, warrenguard_config::unix_now()) {
        return Admission::Admitted;
    }
    // Refused: distinguish an explicit ban (on the CRL) from a lapsed/absent
    // subscription so the client shows a suspension rather than a renew prompt.
    // A banned pubkey carries its opaque reason code through to the sealed
    // reply so the client can specialize the message (`0` when the CRL
    // recorded no specific reason).
    match allowlist.crl_reason_code(&wpk) {
        Some(reason_code) => Admission::Banned(reason_code),
        None => Admission::NotAuthorized,
    }
}

/// Bool view of [`classify_admission`] (admit/refuse), for the unit tests
/// that only assert the gate decision and not its ban-vs-not-authorized
/// refinement. The production setup path uses `classify_admission` directly.
#[cfg(test)]
fn allowlist_admits(
    allowlist: Option<&AllowlistHandle>,
    control_msg: Option<&WarrenControlMessage>,
    exit_id: &ExitId,
    encapsulated_key: &EncapsulatedKeyBytes,
) -> bool {
    matches!(
        classify_admission(allowlist, control_msg, exit_id, encapsulated_key),
        Admission::Admitted
    )
}

/// Upper bound on a single multi-hop setup-stream message
/// (`read_to_end` cap). Mirror of
/// `warrenguard_relay::MAX_MULTIHOP_SETUP_FRAME_BYTES` and the client-side
/// constant. The setup frame is one HPKE-sealed `WarrenMultihopFrame`
/// of a few hundred bytes; 64 KiB bounds the memory a hostile dialer
/// can force the exit to buffer on the setup stream.
const MAX_MULTIHOP_SETUP_FRAME_BYTES: usize = 64 * 1024;

/// How long a client setup will wait for the FIRST allowlist sync after a
/// cold start before the gate is evaluated anyway (see the call site in
/// [`process_setup_frame`]). Comfortably under the client's QUIC idle
/// timeout (the client `read_to_end`s the setup reply with no shorter
/// deadline of its own) and the refresh loop's first poll fires
/// immediately at boot, so the real wait is normally sub-second; this only
/// caps the pathological "backend down at boot with no disk cache" case.
const ALLOWLIST_FIRST_SYNC_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Bounded wait for the peer to acknowledge the sealed rejection reply
/// before the connection is closed: `Connection::close` drops stream
/// data still in flight, which would strand the detail.
const REJECT_REPLY_ACK_TIMEOUT: Duration = Duration::from_secs(3);

/// Seal `detail` to the client over the setup stream, wait (bounded) for
/// delivery, then close the relay-facing connection with the single
/// opaque policy-rejection code and EMPTY reason bytes.
///
/// Anti-oracle invariant: the exit's TLS peer on this connection is the
/// RELAY, hostile by threat model. Every policy rejection MUST produce
/// the identical close (code [`WARREN_MH_REJECTED`], no reason bytes) so
/// the relay cannot learn the client's subscription status; the cause
/// detail travels HPKE-sealed to the client only. Do not reintroduce
/// per-cause close codes or ASCII reasons on this branch.
async fn reply_sealed_detail_then_close(
    send: &mut SendStream,
    term: &SetupTermination,
    epoch: u32,
    reverse_seq: &AtomicU64,
    conn: &Connection,
    detail: &WarrenControlMessage,
) {
    if let Ok(plaintext) = encode_control(detail)
        && let Some(bytes) = term.seal_reply(
            &plaintext,
            epoch,
            reverse_seq.fetch_add(1, Ordering::AcqRel),
        )
        && send.write_all(&bytes).await.is_ok()
        && send.finish().is_ok()
    {
        // `stopped()` after `finish()` resolves once the peer has acked
        // all stream data (quinn 0.11 contract); without it the close
        // below could drop the sealed detail from flight. Bounded so a
        // peer that never acks cannot hold the rejected connection open.
        let _ = tokio::time::timeout(REJECT_REPLY_ACK_TIMEOUT, send.stopped()).await;
    }
    conn.close(quinn::VarInt::from_u32(WARREN_MH_REJECTED), &[]);
}

/// The sealed detail refusing the token of a v7 `request`: why, for a client
/// that asked with `IpRequestV7Detailed`, and the plain `Rejected` for one
/// that sent `IpRequestV7`, which predates `TokenRejected` and would read it as
/// a failed setup, presenting the same token again instead of its next one.
fn token_refusal_detail(request: &WarrenControlMessage, in_use: bool) -> WarrenControlMessage {
    match request {
        WarrenControlMessage::IpRequestV7Detailed { .. }
        | WarrenControlMessage::IpRequestV7Dated { .. } => {
            let code = if in_use {
                warrenguard_multihop::TokenRejectCode::SerialInUse
            } else {
                warrenguard_multihop::TokenRejectCode::Unspecified
            };
            WarrenControlMessage::TokenRejected {
                reason_code: code.code(),
            }
        }
        _ => WarrenControlMessage::Rejected,
    }
}

/// The refusal a legacy (undated) setup gets under
/// [`SessionBindingPolicy::RequireBound`]: the answer its sender already reads
/// as a policy refusal, never a variant it predates.
fn legacy_refusal_detail(request: Option<&WarrenControlMessage>) -> WarrenControlMessage {
    match request {
        Some(WarrenControlMessage::IpRequestV7Detailed { .. }) => {
            WarrenControlMessage::TokenRejected {
                reason_code: warrenguard_multihop::TokenRejectCode::Unspecified.code(),
            }
        }
        Some(WarrenControlMessage::IpRequestRoute { .. }) => WarrenControlMessage::RouteRejected {
            reason_code: warrenguard_multihop::RouteRejectCode::Unspecified.code(),
        },
        _ => WarrenControlMessage::Rejected,
    }
}

/// Whether a v7 setup on `serial` would join a live session it is not part of.
///
/// Every client of a wallet holds the same token batch, so two devices can
/// lead with one serial. The control plane renews a serial re-presented at the
/// exit that holds it, so this exit is the only place that can tell a second
/// device from the session's own bonded leg or redial: those name an address
/// the session holds, and a second device starts fresh or names an address of
/// its own. Refused as in use, it walks to its next token, which keeps one
/// serial to one session, one rate budget and one lease. A hint-less request
/// keeps the historical sharing.
fn serial_held_by_another_session<C: ClosableConn>(
    registry: Option<&Arc<MultihopSessionRegistry<C>>>,
    ip_allocator: &Mutex<IpAllocator>,
    serial: &[u8; TOKEN_SERIAL_LEN],
    prefer_ipv4: Option<[u8; 4]>,
) -> bool {
    let Some(registry) = registry else {
        return false;
    };
    if !registry.is_token_serial_live(serial) {
        return false;
    }
    match SessionIntent::from_prefer_ipv4(prefer_ipv4) {
        SessionIntent::Legacy => false,
        SessionIntent::Fresh => true,
        SessionIntent::Join(addr) => !ip_allocator.lock().held_by_pubkey(addr, serial),
    }
}

/// Per-connection state established during the reliable setup-stream
/// phase and handed to the datagram pump. By the time the pump runs the
/// HPKE context, the allocated IP, and the downlink route are all
/// already installed, so the datagram path only ever sees DATA frames.
struct ConnSetup {
    /// HPKE session derived from the setup frame's `encapsulated_key`.
    session: Arc<ExitSession>,
    /// The setup frame's key, the first one a bound connection accepts.
    /// Identity material: never logged.
    encapsulated_key: EncapsulatedKeyBytes,
    /// Whether the setup was dated: the data plane then accepts only the keys
    /// the client authorized (doc 116).
    bound: bool,
    /// The anti-replay window that recorded the setup frame, which a bound
    /// connection keeps for the setup key as long as it lives.
    replay: Arc<Mutex<EpochReplayWindows>>,
    /// Epoch of the setup frame (the pump installs `(session, epoch)`
    /// into the shared `current` slot before pumping).
    epoch: u32,
    /// IP allocated for this connection, already announced to the client
    /// over the setup stream as an `IpAssign` and registered as its downlink
    /// route. Setup refuses any connection it could not assign one to, so the
    /// rx pump's anti-spoof gate always has an address to enforce.
    assigned_ip: Ipv4Addr,
    /// Multi-hop `/v2` dual-stack: the IPv6 allocated for this conn,
    /// announced in the same setup-stream `IpAssign`. `None` when the
    /// client is v4-only or the exit has no v6 allocator. Read by the
    /// conn handler to unregister the v6 downlink route on close.
    assigned_ip_v6: Option<Ipv6Addr>,
    /// RAII registration in the live-session registry. Held here so it
    /// drops (and unregisters) exactly when the connection handler ends,
    /// whatever the exit path. `None` when no registry is wired or the
    /// client asserted no account pubkey (permissive mode). Read only via
    /// its `Drop`.
    #[allow(dead_code)]
    revocation_guard: Option<SessionGuard>,
    /// Whether the client's `IpRequest` asked for DAITA. The exit only
    /// drives its per-conn machines for a client that negotiated them:
    /// an un-negotiated peer cannot use the 0xFF dummies (legacy pumps
    /// pay a kernel-rejected TUN write per dummy) and unsolicited cover
    /// traffic blinds rx-based liveness watchdogs (2026-07-15 incident).
    wants_daita: bool,
    /// Bandwidth-budget key for this session (wallet pubkey or v7 token
    /// serial). `None` only in permissive mode where the client asserted
    /// no identity at all: there is nothing to key a shared budget on, so
    /// such a session runs uncapped.
    session_rate_key: Option<SessionRateKey>,
    /// The registry key this connection was admitted under, `None` when no
    /// registry is wired or the session asserted no identity. Tells the
    /// pump whether an anchor request comes from a v7 main session.
    session_key: Option<SessionKey>,
}

/// Post-quantum (`/v2`) counterpart of [`ConnSetup`]: the established
/// [`PqExitSession`] plus the same per-connection state, handed to the PQ
/// datagram pump. Separate from [`ConnSetup`] because the two sessions are
/// distinct types sealing distinct wire frames.
#[cfg(feature = "pq-hpke")]
struct ConnSetupPq {
    session: Arc<PqExitSession>,
    /// Cache key of `session`, from the setup frame. The frame authenticated
    /// before the exit sealed its reply, so it may pick the entry the pump's
    /// keepalive refreshes. Identity material: never logged.
    encapsulated_key: EncapsulatedKeyBytes,
    /// See [`ConnSetup::bound`].
    bound: bool,
    /// See [`ConnSetup::replay`].
    replay: Arc<Mutex<EpochReplayWindows>>,
    epoch: u32,
    assigned_ip: Ipv4Addr,
    assigned_ip_v6: Option<Ipv6Addr>,
    #[allow(dead_code)]
    revocation_guard: Option<SessionGuard>,
    /// See [`ConnSetup::session_rate_key`].
    session_rate_key: Option<SessionRateKey>,
    /// See [`ConnSetup::session_key`].
    session_key: Option<SessionKey>,
}

/// Which datapath a completed setup selected. A `/v1` connection runs the
/// existing classical pump; a `/v2` connection runs the PQ pump. Homogeneous
/// per connection: the client picks one seal for the whole session.
enum SetupOutcome {
    V1(ConnSetup),
    #[cfg(feature = "pq-hpke")]
    V2(ConnSetupPq),
}

/// PQ setup material threaded through the setup path. Present only when the exit
/// was built with `pq-hpke` AND an X-Wing secret was attached
/// ([`ExitTerminateCtx::with_xwing_secret`]); absent means classical-only, so a
/// `/v2` frame is dropped rather than terminated.
#[cfg(feature = "pq-hpke")]
#[derive(Clone)]
pub(crate) struct PqSetup {
    cache: Arc<PqSessionCache>,
    secret: Arc<XWingRecipientSecretKey>,
    /// The previous generation, still opened inside its overlap.
    previous: Option<PreviousSealKeys>,
    /// See [`ExitTerminateCtx::with_seal_rotation`].
    rotation: Option<Arc<SealRotation>>,
    /// See [`ExitTerminateCtx::with_v2_drain_signal`].
    drain_signal: bool,
}

/// Crypto wrapper unifying setup-frame handling across `/v1` and `/v2` so the
/// admission/allocation/registry core in [`process_setup_frame`] stays a single
/// copy. Holds the decoded setup frame, the established termination session, and
/// the session-scoped anti-replay window.
enum SetupTermination {
    V1 {
        session: Arc<ExitSession>,
        frame: WarrenMultihopFrame,
        replay: Arc<Mutex<EpochReplayWindows>>,
    },
    #[cfg(feature = "pq-hpke")]
    V2 {
        session: Arc<PqExitSession>,
        frame: WarrenMultihopFrameV2,
        replay: Arc<Mutex<EpochReplayWindows>>,
    },
}

impl SetupTermination {
    fn encapsulated_key(&self) -> EncapsulatedKeyBytes {
        match self {
            Self::V1 { frame, .. } => frame.encapsulated_key,
            #[cfg(feature = "pq-hpke")]
            Self::V2 { frame, .. } => frame.encapsulated_key,
        }
    }

    fn epoch(&self) -> u32 {
        match self {
            Self::V1 { frame, .. } => frame.epoch,
            #[cfg(feature = "pq-hpke")]
            Self::V2 { frame, .. } => frame.epoch,
        }
    }

    /// The suite the setup frame was sealed with.
    fn suite(&self) -> KemSuite {
        match self {
            Self::V1 { .. } => KemSuite::Dhkem,
            #[cfg(feature = "pq-hpke")]
            Self::V2 { .. } => KemSuite::XWing768,
        }
    }

    fn seq(&self) -> u64 {
        match self {
            Self::V1 { frame, .. } => frame.seq,
            #[cfg(feature = "pq-hpke")]
            Self::V2 { frame, .. } => frame.seq,
        }
    }

    fn replay(&self) -> &Arc<Mutex<EpochReplayWindows>> {
        match self {
            Self::V1 { replay, .. } => replay,
            #[cfg(feature = "pq-hpke")]
            Self::V2 { replay, .. } => replay,
        }
    }

    /// Open (decrypt) the setup frame with the established session.
    fn open(&self) -> Result<Vec<u8>, MultihopError> {
        match self {
            Self::V1 { session, frame, .. } => session.open(frame),
            #[cfg(feature = "pq-hpke")]
            Self::V2 { session, frame, .. } => session.open(frame),
        }
    }

    /// Seal a reply plaintext into the encoded reverse frame bytes.
    fn seal_reply(&self, plaintext: &[u8], epoch: u32, seq: u64) -> Option<Vec<u8>> {
        match self {
            Self::V1 { session, .. } => session
                .seal_response(plaintext, epoch, seq)
                .ok()
                .and_then(|f| encode_frame(&f).ok()),
            #[cfg(feature = "pq-hpke")]
            Self::V2 { session, .. } => session
                .seal_response(plaintext, epoch, seq)
                .ok()
                .and_then(|f| encode_frame_v2(&f).ok()),
        }
    }

    fn into_outcome(
        self,
        assigned_ip: Ipv4Addr,
        assigned_ip_v6: Option<Ipv6Addr>,
        revocation_guard: Option<SessionGuard>,
        wants_daita: bool,
        session_rate_key: Option<SessionRateKey>,
        bound: bool,
    ) -> SetupOutcome {
        let session_key = revocation_guard.as_ref().map(|guard| guard.key);
        match self {
            Self::V1 {
                session,
                frame,
                replay,
            } => SetupOutcome::V1(ConnSetup {
                session,
                encapsulated_key: frame.encapsulated_key,
                bound,
                replay,
                epoch: frame.epoch,
                assigned_ip,
                assigned_ip_v6,
                revocation_guard,
                wants_daita,
                session_rate_key,
                session_key,
            }),
            #[cfg(feature = "pq-hpke")]
            Self::V2 {
                session,
                frame,
                replay,
            } => SetupOutcome::V2(ConnSetupPq {
                session,
                encapsulated_key: frame.encapsulated_key,
                bound,
                replay,
                epoch: frame.epoch,
                assigned_ip,
                assigned_ip_v6,
                revocation_guard,
                session_rate_key,
                session_key,
            }),
        }
    }
}

/// Decode the setup frame, select `/v1` vs `/v2` by its version byte, and build
/// the matching termination session (classical from the `SessionCache`, PQ by
/// X-Wing-decapsulating the setup frame's `pq_ct`). Returns `None` (drop) on a
/// decode/exit_id/build failure, or on a `/v2` frame when the exit is not
/// PQ-capable.
fn build_setup_termination(
    bytes: &[u8],
    exit_id: ExitId,
    privkey: &Arc<ClassicalSealKeys>,
    cache: &Arc<SessionCache>,
    #[cfg(feature = "pq-hpke")] pq: Option<&PqSetup>,
) -> Option<SetupTermination> {
    #[cfg(feature = "pq-hpke")]
    if bytes.first() == Some(&warrenguard_multihop::WARREN_HPKE_VERSION_V2) {
        // A `/v2` frame with no PQ material configured is dropped: this exit did
        // not publish an ML-KEM key, so no honest client sends it one.
        let pq = pq?;
        let frame = decode_frame_v2(bytes).ok()?;
        if frame.exit_id != exit_id {
            tracing::debug!("multihop: v2 setup frame exit_id mismatch");
            return None;
        }
        if frame.pq_ct.is_empty() {
            // A setup frame MUST carry the ML-KEM ciphertext to establish the
            // session; a first frame without it cannot bootstrap PQ.
            tracing::debug!("multihop: v2 setup frame missing pq_ct");
            return None;
        }
        let handle = pq
            .cache
            .establish_or_get_by(&frame.encapsulated_key, None, || {
                seal_keys::pq_session_for(
                    &pq.secret,
                    pq.previous.as_ref(),
                    pq.rotation.as_ref(),
                    &frame,
                    exit_id,
                    SystemTime::now(),
                )
            })
            .ok()?;
        return Some(SetupTermination::V2 {
            session: handle.session,
            frame,
            replay: handle.replay_windows,
        });
    }
    let frame = decode_frame(bytes).ok()?;
    if frame.exit_id != exit_id {
        tracing::debug!("multihop: setup frame exit_id mismatch");
        return None;
    }
    let handle = cache
        .get_or_insert(&frame.encapsulated_key, None, || {
            privkey.session_for(&frame, exit_id, SystemTime::now())
        })
        .ok()?;
    Some(SetupTermination::V1 {
        session: handle.session,
        frame,
        replay: handle.replay_windows,
    })
}

/// Source of the setup-stream bytes for [`process_setup_frame`].
///
/// - [`SetupSource::AcceptFromConn`]: the standalone exit listener
///   accepts the client→exit bidi stream itself.
/// - [`SetupSource::PreRead`]: the unified `:443` dispatcher has already
///   accepted the bidi stream and read the frame (to peek the `exit_id`
///   for routing), so it hands the send half + verbatim bytes straight
///   through. A second `accept_bi` on the same stream is impossible, so
///   this variant skips the read entirely.
pub enum SetupSource {
    /// The standalone exit listener accepts the bidi stream itself.
    AcceptFromConn,
    /// The unified `:443` dispatcher has already accepted the stream and
    /// read the setup frame; it hands the pieces straight through.
    PreRead {
        /// Send half of the already-accepted client→exit bidi stream.
        send: SendStream,
        /// Verbatim setup-frame bytes the dispatcher already read.
        frame_bytes: Vec<u8>,
    },
}

/// Run the exit-side setup-stream phase: accept the client→exit bidi
/// stream (shuttled by the relay), read the setup frame, then delegate
/// to [`process_setup_frame`]. Used by the standalone exit listener; the
/// unified dispatcher calls [`process_setup_frame`] directly with the
/// stream it already accepted (see [`SetupSource::PreRead`]).
///
/// Returns `None` (after closing/resetting as appropriate) on any
/// stream, decode, exit_id, replay, or HPKE failure; the caller then
/// abandons the connection without starting the datagram pump.
#[allow(clippy::too_many_arguments)]
async fn accept_setup_stream(
    conn: &Connection,
    privkey: &Arc<ClassicalSealKeys>,
    exit_id: ExitId,
    cache: &Arc<SessionCache>,
    ip_allocator: &Mutex<IpAllocator>,
    ip_allocator_v6: Option<&Arc<Mutex<IpAllocatorV6>>>,
    conn_id: ConnId,
    router: &MultihopTunRouter,
    down_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    reverse_seq: &AtomicU64,
    allowlist: Option<&AllowlistHandle>,
    session_registry: Option<&Arc<MultihopSessionRegistry>>,
    token_admitter: Option<&Arc<dyn SessionTokenAdmitter>>,
    wallet_gate: Option<&Arc<dyn WalletSessionGate>>,
    route_admitter: Option<&route::RouteGate>,
    offered_daita: Option<&warrenguard_wire::DaitaConfig>,
    freshness: &binding::SetupFreshness,
    #[cfg(feature = "pq-hpke")] pq: Option<&PqSetup>,
) -> Option<SetupOutcome> {
    let (send, mut recv) = match conn.accept_bi().await {
        Ok(pair) => pair,
        Err(e) => {
            tracing::debug!(error = %e, "multihop: client never opened the setup stream");
            return None;
        }
    };
    let bytes = match recv.read_to_end(MAX_MULTIHOP_SETUP_FRAME_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            tracing::debug!(error = %e, "multihop: setup stream read failed");
            return None;
        }
    };
    process_setup_frame(
        send,
        bytes,
        conn,
        privkey,
        exit_id,
        cache,
        ip_allocator,
        ip_allocator_v6,
        conn_id,
        router,
        down_tx,
        reverse_seq,
        allowlist,
        session_registry,
        token_admitter,
        wallet_gate,
        route_admitter,
        offered_daita,
        freshness,
        #[cfg(feature = "pq-hpke")]
        pq,
    )
    .await
}

/// Decode an already-read setup frame, derive the HPKE session, allocate
/// the IP, register the downlink route, and write the sealed `IpAssign`
/// reply back on `send`.
///
/// The setup frame's `(epoch, seq)` is recorded in the session-scoped
/// anti-replay window (held in the `SessionCache` entry) so a later DATA
/// datagram, on this or any other connection sharing the same HPKE
/// session, cannot replay it. On pool exhaustion the helper writes an
/// `IpExhausted` reply and returns `None` so the caller closes the
/// connection.
///
/// Returns `None` (after closing/resetting as appropriate) on any
/// decode, exit_id, replay, or HPKE failure; the caller then abandons
/// the connection without starting the datagram pump.
#[allow(clippy::too_many_arguments)]
async fn process_setup_frame(
    mut send: SendStream,
    bytes: Vec<u8>,
    conn: &Connection,
    privkey: &Arc<ClassicalSealKeys>,
    exit_id: ExitId,
    cache: &Arc<SessionCache>,
    ip_allocator: &Mutex<IpAllocator>,
    ip_allocator_v6: Option<&Arc<Mutex<IpAllocatorV6>>>,
    conn_id: ConnId,
    router: &MultihopTunRouter,
    down_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    reverse_seq: &AtomicU64,
    allowlist: Option<&AllowlistHandle>,
    session_registry: Option<&Arc<MultihopSessionRegistry>>,
    token_admitter: Option<&Arc<dyn SessionTokenAdmitter>>,
    wallet_gate: Option<&Arc<dyn WalletSessionGate>>,
    route_admitter: Option<&route::RouteGate>,
    offered_daita: Option<&warrenguard_wire::DaitaConfig>,
    freshness: &binding::SetupFreshness,
    #[cfg(feature = "pq-hpke")] pq: Option<&PqSetup>,
) -> Option<SetupOutcome> {
    let term = build_setup_termination(
        &bytes,
        exit_id,
        privkey,
        cache,
        #[cfg(feature = "pq-hpke")]
        pq,
    )?;
    let epoch = term.epoch();
    let encapsulated_key = term.encapsulated_key();
    let plaintext = match term.open() {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "multihop: setup frame HPKE open failed");
            return None;
        }
    };
    // Record the setup (epoch, seq) in the session-scoped window so a
    // DATA datagram on this or any other connection sharing this session
    // cannot replay it.
    if term
        .replay()
        .lock()
        .check_and_record(term.seq(), epoch)
        .is_err()
    {
        tracing::debug!("multihop: setup frame failed anti-replay");
        return None;
    }
    let control_msg = warrenguard_multihop::try_decode_control(&plaintext)
        .ok()
        .flatten();

    // Seal floor, before freshness and admission: a setup sealed with a suite
    // below it is refused whoever sent it. A dated request learns why; a
    // legacy one gets the refusal it already reads, never a variant it
    // predates.
    let suite = term.suite();
    let seal_metrics = crate::metrics::setup_seal_metrics();
    if suite < freshness.min_seal_suite {
        seal_metrics.record(suite, crate::metrics::SetupSealResult::BelowFloor);
        tracing::debug!(
            suite = suite.text_id(),
            "multihop: setup sealed below the seal floor; sealed detail + opaque close"
        );
        let detail = match control_msg.as_ref() {
            Some(request) if request.setup_unix_secs().is_some() => {
                WarrenControlMessage::SetupRefused {
                    reason_code: warrenguard_multihop::SetupRefusalCode::SealSuiteBelowFloor.code(),
                }
            }
            request => legacy_refusal_detail(request),
        };
        reply_sealed_detail_then_close(&mut send, &term, epoch, reverse_seq, conn, &detail).await;
        return None;
    }
    seal_metrics.record(suite, crate::metrics::SetupSealResult::Accepted);

    let is_wallet_request = matches!(
        control_msg,
        Some(WarrenControlMessage::IpRequest { .. } | WarrenControlMessage::IpRequestDated { .. })
    );

    // Freshness, before any admission work: a dated setup too far from this
    // exit's clock, or whose key this exit already saw, is refused, and the
    // connection of one that passes is bound (doc 116). The time sits inside
    // the sealed plaintext, so the holder of a captured frame cannot re-date
    // it without a new key.
    let dated_at = control_msg
        .as_ref()
        .and_then(WarrenControlMessage::setup_unix_secs);
    let bound = dated_at.is_some();
    let freshness_metrics = crate::metrics::setup_freshness_metrics();
    match dated_at {
        Some(client_unix_secs) => {
            let refusal = freshness.check(
                &encapsulated_key,
                client_unix_secs,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default(),
                Instant::now(),
            );
            if let Some((result, code)) = refusal {
                freshness_metrics.record(result);
                tracing::debug!(
                    reason = code.as_str(),
                    "multihop: dated setup refused; sealed detail + opaque close"
                );
                reply_sealed_detail_then_close(
                    &mut send,
                    &term,
                    epoch,
                    reverse_seq,
                    conn,
                    &WarrenControlMessage::SetupRefused {
                        reason_code: code.code(),
                    },
                )
                .await;
                return None;
            }
            freshness_metrics.record(crate::metrics::SetupFreshnessResult::Dated);
        }
        None if freshness.policy == SessionBindingPolicy::RequireBound => {
            freshness_metrics.record(crate::metrics::SetupFreshnessResult::LegacyRefused);
            tracing::debug!(
                "multihop: undated setup refused, binding is required; sealed detail + opaque close"
            );
            reply_sealed_detail_then_close(
                &mut send,
                &term,
                epoch,
                reverse_seq,
                conn,
                &legacy_refusal_detail(control_msg.as_ref()),
            )
            .await;
            return None;
        }
        None => freshness_metrics.record(crate::metrics::SetupFreshnessResult::Legacy),
    }

    // Cold-start grace (deploy / reboot / fresh immutable host with no
    // disk cache): the in-memory allowlist is empty until the refresh
    // loop's first poll lands. Hard-rejecting every client in that window
    // closes their connection with NotAllowlisted, which the client treats
    // as a definitive per-attempt refusal and answers with a reconnect
    // storm (observed after an exit update while a client was connected).
    // Instead, hold this setup briefly for the first sync, then evaluate
    // the gate normally. Bounded, so a backend that never answers still
    // fails closed after the grace. Once the exit has synced once, this
    // returns instantly (steady state pays nothing). Only the wallet arm
    // reads the allowlist: a token or a route setup is never held for it.
    if is_wallet_request
        && freshness.legacy_setups == LegacySetupPolicy::Gate
        && let Some(al) = allowlist
        && al.last_success_unix_secs() == 0
        && !al.wait_for_first_sync(ALLOWLIST_FIRST_SYNC_GRACE).await
    {
        tracing::warn!(
            "multihop: allowlist not yet synced after grace; evaluating client \
             against the current (empty) allowlist"
        );
    }

    // H1: authorize the client and resolve the sticky-allocation key BEFORE
    // any allocation work. Two admission arms:
    //  - v7 `IpRequestV7`: verify a Privacy Pass token OFFLINE and spend its
    //    serial via the injected `SessionTokenAdmitter`. The exit never learns
    //    the wallet; the anonymous serial (pubkey-shaped) becomes the sticky
    //    key. A v7-incapable exit (no admitter) rejects.
    //  - v6 `IpRequest`: the existing allowlist + proof-of-possession gate,
    //    keyed on the asserted account pubkey (behaviour unchanged).
    // A rejected client gets the sealed detail + an opaque close, so the
    // relay cannot distinguish rejection causes.
    let sticky_pubkey: Option<[u8; 32]>;
    let token_serial: Option<[u8; 32]>;
    // The rate class the admitted token names, if any.
    let mut token_rate: Option<RateOverride> = None;
    let (wants_ipv6, wants_daita): (bool, bool);
    let prefer_ipv4: Option<[u8; 4]>;
    // Set only for an admitted route session: its route serial and the
    // locator it presented, retained for the deployer's renewal.
    let mut route: Option<([u8; ROUTE_SERIAL_LEN], RouteBlob)> = None;
    (
        sticky_pubkey,
        wants_ipv6,
        wants_daita,
        token_serial,
        prefer_ipv4,
    ) = match (
        control_msg.as_ref().and_then(RouteSetupRequest::of),
        control_msg.as_ref(),
    ) {
        //  - route `IpRequestRoute` (either route admission version):
        //    admitted against the device's anchored main session through
        //    the injected `RouteAdmitter`; the route serial becomes the
        //    sticky key. No admitter: not offered.
        (Some(request), _) => {
            // A route the deployer could never renew (no registry to list
            // it) is not offered either.
            let verdict = match (route_admitter, session_registry) {
                (Some(gate), Some(_)) => gate.admit_route(&request.locator).await,
                _ => RouteAdmission::Refuse(warrenguard_multihop::RouteRejectCode::NotOffered),
            };
            match verdict {
                RouteAdmission::Admit { route_serial } => {
                    crate::metrics::route_admission_metrics().record_admitted();
                    let serial = *route_serial.as_bytes();
                    route = Some((serial, request.locator));
                    (
                        Some(serial),
                        request.wants_ipv6,
                        request.wants_daita,
                        None,
                        request.prefer_ipv4,
                    )
                }
                RouteAdmission::Refuse(code) => {
                    crate::metrics::route_admission_metrics().record_refused(code);
                    tracing::debug!(
                        code = code.as_str(),
                        "multihop: route setup refused; sealed detail + opaque close"
                    );
                    reply_sealed_detail_then_close(
                        &mut send,
                        &term,
                        epoch,
                        reverse_seq,
                        conn,
                        &WarrenControlMessage::RouteRejected {
                            reason_code: code.code(),
                        },
                    )
                    .await;
                    return None;
                }
                // `RouteAdmission` is non-exhaustive: a verdict this build
                // does not know refuses, since route admission fails closed.
                _ => {
                    crate::metrics::route_admission_metrics()
                        .record_refused(warrenguard_multihop::RouteRejectCode::Unspecified);
                    reply_sealed_detail_then_close(
                        &mut send,
                        &term,
                        epoch,
                        reverse_seq,
                        conn,
                        &WarrenControlMessage::RouteRejected { reason_code: 0 },
                    )
                    .await;
                    return None;
                }
            }
        }
        (
            None,
            Some(
                request @ (WarrenControlMessage::IpRequestV7 {
                    session_tokens,
                    wants_ipv6,
                    wants_daita,
                    prefer_ipv4,
                }
                | WarrenControlMessage::IpRequestV7Detailed {
                    session_tokens,
                    wants_ipv6,
                    wants_daita,
                    prefer_ipv4,
                }
                | WarrenControlMessage::IpRequestV7Dated {
                    session_tokens,
                    wants_ipv6,
                    wants_daita,
                    prefer_ipv4,
                    ..
                }),
            ),
        ) => {
            let admitted = match token_admitter {
                Some(admitter) => admitter.admit(session_tokens).await,
                // No admitter configured => this exit is not v7-capable.
                None => warrenguard_server::TokenAdmission::Reject,
            };
            match admitted {
                warrenguard_server::TokenAdmission::Admit { serial, .. }
                    if serial_held_by_another_session(
                        session_registry,
                        ip_allocator,
                        &serial,
                        *prefer_ipv4,
                    ) =>
                {
                    crate::metrics::admission_metrics().record(SetupAdmission::TokenRefused);
                    tracing::debug!(
                        "multihop: v7 setup rejected - its serial holds a live session it does \
                         not belong to; sealed detail + opaque close"
                    );
                    reply_sealed_detail_then_close(
                        &mut send,
                        &term,
                        epoch,
                        reverse_seq,
                        conn,
                        &token_refusal_detail(request, true),
                    )
                    .await;
                    return None;
                }
                warrenguard_server::TokenAdmission::Admit { serial, rate } => {
                    crate::metrics::admission_metrics().record(SetupAdmission::TokenAdmitted);
                    token_rate = rate;
                    (
                        Some(serial),
                        *wants_ipv6,
                        *wants_daita,
                        Some(serial),
                        *prefer_ipv4,
                    )
                }
                refusal => {
                    crate::metrics::admission_metrics().record(SetupAdmission::TokenRefused);
                    let in_use = refusal == warrenguard_server::TokenAdmission::SerialInUse;
                    tracing::debug!(
                        in_use,
                        "multihop: v7 setup rejected - token invalid/denied; sealed detail + opaque close"
                    );
                    reply_sealed_detail_then_close(
                        &mut send,
                        &term,
                        epoch,
                        reverse_seq,
                        conn,
                        &token_refusal_detail(request, in_use),
                    )
                    .await;
                    return None;
                }
            }
        }
        (_, other) => {
            let refused_by_policy = freshness.legacy_setups == LegacySetupPolicy::Refuse;
            let verdict = if refused_by_policy {
                Admission::NotAuthorized
            } else {
                classify_admission(allowlist, other, &exit_id, &encapsulated_key)
            };
            match verdict {
                Admission::Admitted => {}
                verdict => {
                    if is_wallet_request {
                        crate::metrics::admission_metrics().record(if refused_by_policy {
                            SetupAdmission::WalletRetired
                        } else {
                            SetupAdmission::WalletRefused
                        });
                    }
                    // Same opaque close for both (anti-oracle); only the
                    // client-sealed detail distinguishes a ban (suspension)
                    // from a lapsed/absent subscription (renew). A ban carries
                    // its opaque reason code so the client specializes the
                    // suspension message.
                    let detail = match verdict {
                        Admission::Banned(reason_code) => {
                            tracing::debug!(
                                "multihop: setup rejected - account banned (CRL); sealed detail + opaque close"
                            );
                            WarrenControlMessage::RejectedBanned { reason_code }
                        }
                        // A dated request is never answered with the plain
                        // `Rejected`: its sender reads that as an exit that
                        // predates it and retries with the legacy request.
                        _ if bound => {
                            tracing::debug!(
                                "multihop: dated setup rejected - client not authorized; sealed detail + opaque close"
                            );
                            WarrenControlMessage::SetupRefused {
                                reason_code: warrenguard_multihop::SetupRefusalCode::Unspecified
                                    .code(),
                            }
                        }
                        _ => {
                            tracing::debug!(
                                "multihop: setup rejected - client not authorized; sealed detail + opaque close"
                            );
                            WarrenControlMessage::Rejected
                        }
                    };
                    reply_sealed_detail_then_close(
                        &mut send,
                        &term,
                        epoch,
                        reverse_seq,
                        conn,
                        &detail,
                    )
                    .await;
                    return None;
                }
            }
            let pk = match other {
                Some(
                    WarrenControlMessage::IpRequest {
                        client_pubkey,
                        wants_ipv6,
                        wants_daita,
                        prefer_ipv4,
                        ..
                    }
                    | WarrenControlMessage::IpRequestDated {
                        client_pubkey,
                        wants_ipv6,
                        wants_daita,
                        prefer_ipv4,
                        ..
                    },
                ) => (*client_pubkey, *wants_ipv6, *wants_daita, *prefer_ipv4),
                _ => (None, false, false, None),
            };
            (pk.0, pk.1, pk.2, None, pk.3)
        }
    };
    // Register this admitted connection in the live-session registry so a
    // mid-session revocation (allowlist removal / CRL) can force-close it
    // (see `MultihopSessionRegistry`). Only meaningful in strict mode
    // where the client asserted an account pubkey; permissive mode has no
    // pubkey to key on and no revocation to enforce.
    //
    // The guard is built immediately (RAII) so every early-return below
    // also unregisters. After registering we RE-CHECK the gate: a
    // revocation broadcast that fired between `allowlist_admits` above and
    // `register` here would have found no connection to close. Because
    // `apply_delta`/`apply_crl_revocations` mutate the allowlist BEFORE
    // broadcasting, `is_allowed_at` already reflects the removal, so this
    // recheck closes the TOCTOU window: a pubkey revoked during setup is
    // refused here even if its broadcast slipped past the registry.
    let revocation_guard = match (
        session_registry,
        sticky_pubkey.map(WarrenPubkey::from_bytes),
    ) {
        (Some(registry), Some(pubkey)) => {
            let key = if token_serial.is_some() {
                SessionKey::TokenSerial(pubkey)
            } else if route.is_some() {
                SessionKey::Route(pubkey)
            } else {
                SessionKey::Wallet(pubkey)
            };
            registry.register_key(key, conn_id, conn.clone());
            if let Some((serial, locator)) = route.as_ref() {
                registry.route.retain_locator(*serial, locator);
            }
            let guard = SessionGuard {
                registry: Arc::clone(registry),
                key,
                conn_id,
            };
            // TOCTOU allowlist recheck applies ONLY to the v6 wallet path: a
            // v7 sticky key is an anonymous token serial, never an allowlist
            // entry, so an `is_allowed_at` on it would spuriously reject. v7
            // authorization already happened at token spend above.
            if token_serial.is_none()
                && route.is_none()
                && let Some(al) = allowlist
                && !al.is_allowed_at(&pubkey, warrenguard_config::unix_now())
            {
                crate::metrics::admission_metrics().record(SetupAdmission::WalletRefused);
                tracing::debug!(
                    "multihop: setup rejected - pubkey revoked during setup (TOCTOU recheck)"
                );
                // `guard` drops here -> unregister; close the connection
                // we just registered so it does not linger.
                conn.close(quinn::VarInt::from_u32(WARREN_MH_REJECTED), &[]);
                return None;
            }
            Some(guard)
        }
        _ => None,
    };

    // The setup reply is sealed and written on the same bidi stream the
    // relay shuttles back to the client, instead of a reverse datagram.
    // A served session must always end up with an address the rx pump can gate
    // its inner packets against, so an exhausted pool refuses the connection
    // with the same opaque close every policy rejection uses (anti-oracle),
    // rather than serving it with a disarmed anti-spoof gate.
    let Some(spec) = allocate_on_first_frame(
        ip_allocator,
        ip_allocator_v6,
        conn_id,
        sticky_pubkey,
        wants_ipv6,
        prefer_ipv4,
    ) else {
        tracing::warn!("ip-nego: no tunnel address at setup; sealed detail + opaque close");
        reply_sealed_detail_then_close(
            &mut send,
            &term,
            epoch,
            reverse_seq,
            conn,
            &WarrenControlMessage::IpExhausted,
        )
        .await;
        return None;
    };
    // A new wallet session is counted by the deployer's gate before it is
    // served (its address is what identifies the session, so it is allocated
    // first); a connection joining one the gate admitted is not asked again.
    // A refused session's address goes back to the pool when the caller
    // releases this connection.
    if let (Some(gate), Some(registry), Some(pubkey), None, None) = (
        wallet_gate,
        session_registry,
        sticky_pubkey,
        token_serial,
        route.as_ref(),
    ) && let wallet::WalletSlot::NeedsGate(session) =
        registry.wallet.slot(pubkey, spec.assigned, conn_id)
    {
        let refusal = match gate.open(&session).await {
            WalletAdmission::Admit => None,
            WalletAdmission::Retired => Some(SetupAdmission::WalletRetired),
            _ => Some(SetupAdmission::WalletDeviceLimit),
        };
        match refusal {
            None => registry.wallet.mark_admitted(&session),
            Some(verdict) => {
                crate::metrics::admission_metrics().record(verdict);
                tracing::debug!(
                    retired = verdict == SetupAdmission::WalletRetired,
                    "multihop: wallet session refused by the session gate; sealed detail + opaque close"
                );
                reply_sealed_detail_then_close(
                    &mut send,
                    &term,
                    epoch,
                    reverse_seq,
                    conn,
                    &WarrenControlMessage::RejectedDeviceLimit,
                )
                .await;
                return None;
            }
        }
    }
    if is_wallet_request {
        crate::metrics::admission_metrics().record(SetupAdmission::WalletAdmitted);
    }
    if !crate::ip_pool::renew_before_routing(ip_allocator, spec.assigned).await {
        tracing::warn!(
            "ip-nego: the drawn address could not be renewed; sealed detail + opaque close"
        );
        reply_sealed_detail_then_close(
            &mut send,
            &term,
            epoch,
            reverse_seq,
            conn,
            &WarrenControlMessage::IpExhausted,
        )
        .await;
        return None;
    }
    // Registering the downlink route is what makes an allocated address real:
    // the rx pump gates inner packets against it and the tx task fans out by
    // it.
    router.register(spec.assigned, down_tx.clone());
    if let (Some(registry), Some(guard)) = (session_registry, revocation_guard.as_ref()) {
        registry.record_assigned_ipv4(spec.assigned, guard.key.value());
    }
    // Dual-stack `/v2`: also register the v6 downlink route so the single TUN
    // reader fans out v6 reply packets to this conn by destination address.
    if let Some(v6) = spec.assigned_v6 {
        router.register_v6(v6, down_tx.clone());
    }
    // DAITA capability echo: grant the machine THIS connection runs only when
    // the client asked for it. A client that did not ask is never pushed a
    // spec; a client that asked against an unarmed exit reads the honest `None`
    // ("the defense is not running") instead of believing itself protected.
    let granted_daita = if wants_daita {
        offered_daita.cloned()
    } else {
        None
    };
    let reply_plaintext = match encode_control(&spec.into_control_message(granted_daita)) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "ip-nego: encode IpAssign for setup reply failed");
            return None;
        }
    };

    let seq = reverse_seq.fetch_add(1, Ordering::AcqRel);
    let reply_bytes = match term.seal_reply(&reply_plaintext, epoch, seq) {
        Some(b) => b,
        None => {
            tracing::warn!("multihop: seal/encode setup reply failed");
            return None;
        }
    };
    if let Err(e) = send.write_all(&reply_bytes).await {
        tracing::debug!(error = %e, "multihop: write setup reply failed");
        return None;
    }
    if let Err(e) = send.finish() {
        tracing::debug!(error = %e, "multihop: finish setup reply stream failed");
        return None;
    }
    // No-log (INV-3): the per-session tunnel addresses never reach an event.
    // The v4 pool is /24-scale but the address is still assigned per session,
    // so it is a correlation handle across log lines exactly like the v6 one;
    // only the FAMILY presence (`dual_stack`) and the prefix length are
    // emitted. `crates/warrenguard-multihop-server/tests/log_privacy.rs`
    // enforces this at the source level.
    tracing::debug!(
        dual_stack = spec.assigned_v6.is_some(),
        "ip-nego: IpAssign sent over setup stream"
    );

    // Budget key: the v7 serial when one was admitted (with the rate class
    // its token names, else the network default), else the asserted wallet
    // pubkey so every connection/device of one wallet shares one budget.
    let session_rate_key = match (token_serial, route.as_ref(), sticky_pubkey) {
        (Some(serial), _, _) => Some(match token_rate {
            Some(class) => SessionRateKey::ClassedSerial(serial, class),
            None => SessionRateKey::TokenSerial(serial),
        }),
        (None, Some((serial, _)), _) => Some(SessionRateKey::RouteSerial(*serial)),
        (None, None, Some(wallet)) => Some(SessionRateKey::Wallet(wallet)),
        (None, None, None) => None,
    };
    Some(term.into_outcome(
        spec.assigned,
        spec.assigned_v6,
        revocation_guard,
        wants_daita,
        session_rate_key,
        bound,
    ))
}

/// Run the setup-stream phase from either source: accept the bidi
/// stream from `conn`, or reuse the stream the unified dispatcher
/// already accepted and read.
#[allow(clippy::too_many_arguments)]
async fn run_setup(
    source: SetupSource,
    conn: &Connection,
    privkey: &Arc<ClassicalSealKeys>,
    exit_id: ExitId,
    cache: &Arc<SessionCache>,
    ip_allocator: &Mutex<IpAllocator>,
    ip_allocator_v6: Option<&Arc<Mutex<IpAllocatorV6>>>,
    conn_id: ConnId,
    router: &MultihopTunRouter,
    down_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    reverse_seq: &AtomicU64,
    allowlist: Option<&AllowlistHandle>,
    session_registry: Option<&Arc<MultihopSessionRegistry>>,
    token_admitter: Option<&Arc<dyn SessionTokenAdmitter>>,
    wallet_gate: Option<&Arc<dyn WalletSessionGate>>,
    route_admitter: Option<&route::RouteGate>,
    offered_daita: Option<&warrenguard_wire::DaitaConfig>,
    freshness: &binding::SetupFreshness,
    #[cfg(feature = "pq-hpke")] pq: Option<&PqSetup>,
) -> Option<SetupOutcome> {
    match source {
        SetupSource::AcceptFromConn => {
            accept_setup_stream(
                conn,
                privkey,
                exit_id,
                cache,
                ip_allocator,
                ip_allocator_v6,
                conn_id,
                router,
                down_tx,
                reverse_seq,
                allowlist,
                session_registry,
                token_admitter,
                wallet_gate,
                route_admitter,
                offered_daita,
                freshness,
                #[cfg(feature = "pq-hpke")]
                pq,
            )
            .await
        }
        SetupSource::PreRead { send, frame_bytes } => {
            process_setup_frame(
                send,
                frame_bytes,
                conn,
                privkey,
                exit_id,
                cache,
                ip_allocator,
                ip_allocator_v6,
                conn_id,
                router,
                down_tx,
                reverse_seq,
                allowlist,
                session_registry,
                token_admitter,
                wallet_gate,
                route_admitter,
                offered_daita,
                freshness,
                #[cfg(feature = "pq-hpke")]
                pq,
            )
            .await
        }
    }
}

/// Doctrine 2-5 s overlap window after a client rekey, enforced
/// symmetrically on the exit-side session cache. After this TTL the
/// cached entry for an old encapsulated key is dropped so the cache
/// does not grow unboundedly across thousands of rekeys on a long
/// connection. Cf. `docs/19-WARREN-MULTIHOP-DESIGN.md` § 11.6 and
/// `warren_multihop_doctrine_v1` memory.
///
/// For `/v2` the bound is not wall-clock blind: [`serve_pq_datagram_pump`]
/// runs a per-connection keepalive that refreshes the live session's entry
/// (see [`PqSessionCache::refresh`]) at roughly half the TTL, so a
/// still-connected client survives an idle gap longer than the TTL. Only a
/// session whose connection has actually gone away ages out.
const SESSION_CACHE_TTL: Duration = Duration::from_secs(5);

/// HKDF info string binding the X25519 multihop IKM derivation to the
/// `/v1` PKI namespace. Freezing this string is required so two exits
/// holding the same Ed25519 mnemonic also share the same X25519 HPKE
/// recipient pubkey across restarts.
const X25519_DERIVATION_INFO: &[u8] = b"warren/exit/multihop-x25519/v1";

/// Errors raised by the multihop exit termination path.
#[derive(Debug, Error)]
pub enum MultihopExitError {
    /// The IKM file was shorter than the required 32 bytes.
    #[error("IKM file too short: expected 32 bytes, got {got}")]
    IkmTooShort {
        /// Bytes actually present in the IKM source.
        got: usize,
    },
    /// `quinn::Endpoint::accept` returned `None` (endpoint was closed).
    #[error("endpoint closed")]
    EndpointClosed,
    /// Underlying I/O failure (TUN or QUIC).
    #[error("multihop I/O error: {0}")]
    Io(String),
}

/// Derive the long-lived X25519 multihop keypair from a 32-byte IKM via
/// HKDF-SHA256 with a fixed `/v1` info tag.
///
/// The output of `HKDF-Expand(salt=None, ikm, info=X25519_DERIVATION_INFO, 32)`
/// is fed as IKM to
/// [`warrenguard_multihop::test_support::derive_exit_keypair`], which then
/// runs RFC 9180's `DeriveKeyPair` to produce the X25519 secret/public
/// pair. This pipeline gives a stable pubkey for as long as the
/// upstream 32-byte input does not change.
///
/// # Errors
///
/// Returns [`MultihopExitError::IkmTooShort`] if `ikm` has fewer than 32
/// bytes.
pub fn derive_x25519_keypair(
    ikm: &[u8],
) -> Result<(WarrenKemPrivateKey, WarrenKemPublicKey), MultihopExitError> {
    if ikm.len() < 32 {
        return Err(MultihopExitError::IkmTooShort { got: ikm.len() });
    }
    let mut expanded = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(None, ikm);
    hk.expand(X25519_DERIVATION_INFO, &mut expanded)
        .expect("HKDF-Expand 32 bytes always succeeds with sha256");
    let (priv_key, pub_key) = warrenguard_multihop::test_support::derive_exit_keypair(&expanded);
    Ok((priv_key, pub_key))
}

/// Derive the 32-byte X25519 IKM from an Ed25519 signing key.
///
/// Used when an operator runs `warren-exit --multihop` without
/// supplying a dedicated `--multihop-x25519-ikm` file: the X25519
/// material is then deterministically bound to the existing Ed25519
/// identity, so the multihop pubkey rotates exactly when the exit
/// rotates its Ed25519 identity (cf. `provision-warren-exit.sh
/// --ephemeral-identity`).
#[must_use]
pub fn derive_x25519_ikm_from_ed25519(signing_key: &SigningKey) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, &signing_key.to_bytes());
    let mut ikm = [0u8; 32];
    hk.expand(X25519_DERIVATION_INFO, &mut ikm)
        .expect("HKDF-Expand 32 bytes always succeeds with sha256");
    ikm
}

/// HKDF info tag for deriving the exit's ML-KEM-768 keygen IKM from its Ed25519
/// identity. DISTINCT from [`X25519_DERIVATION_INFO`] so the ML-KEM IKM and the
/// X25519 IKM never coincide. Frozen: changing it rotates every exit's published
/// ML-KEM key (old signed descriptors and in-flight PQ sessions would break).
#[cfg(feature = "pq-hpke")]
const MLKEM768_DERIVATION_INFO: &[u8] = b"warren/exit/multihop-mlkem768/v1";

/// Derive the 32-byte ML-KEM-768 keygen IKM from an Ed25519 signing key, the
/// post-quantum sibling of [`derive_x25519_ikm_from_ed25519`]. Domain-separated
/// so the exit's ML-KEM key is bound to (and rotates with) the same identity as
/// its X25519 multihop key, with no separately persisted secret.
#[cfg(feature = "pq-hpke")]
#[must_use]
pub fn derive_mlkem768_ikm_from_ed25519(signing_key: &SigningKey) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, &signing_key.to_bytes());
    let mut ikm = [0u8; 32];
    hk.expand(MLKEM768_DERIVATION_INFO, &mut ikm)
        .expect("HKDF-Expand 32 bytes always succeeds with sha256");
    ikm
}

/// Derive the exit's X-Wing recipient keypair from its Ed25519 identity: the
/// X25519 half REUSES the existing multihop key (so the combiner's `pk_X` equals
/// the published descriptor key) and the ML-KEM half is derived from the
/// identity-bound IKM. Returns the secret (holds the decapsulation key for the
/// `/v2` datapath) and the 1184-byte ML-KEM encapsulation key to sign and
/// publish in `exit_mlkem768_pubkey`.
///
/// # Errors
///
/// Propagates [`MultihopExitError::IkmTooShort`] from [`derive_x25519_keypair`]
/// (not reachable here: the derived IKM is always 32 bytes).
#[cfg(feature = "pq-hpke")]
pub fn derive_exit_xwing_from_identity(
    signing_key: &SigningKey,
) -> Result<(warrenguard_multihop::XWingRecipientSecretKey, Vec<u8>), MultihopExitError> {
    let x25519_ikm = derive_x25519_ikm_from_ed25519(signing_key);
    let (x_privkey, _x_pubkey) = derive_x25519_keypair(&x25519_ikm)?;
    let mlkem_ikm = derive_mlkem768_ikm_from_ed25519(signing_key);
    let (secret, public) =
        warrenguard_multihop::derive_exit_xwing_recipient(&x_privkey, &mlkem_ikm);
    Ok((secret, public.mlkem768_ek_bytes()))
}

/// HKDF info prefix of the classical seal key IKM of generation 1 and later;
/// the generation follows as a `u32` big-endian. Generation 0 keeps
/// [`X25519_DERIVATION_INFO`], the derivation every exit served before
/// rotation existed, so adopting generations changes no published key.
const CLASSICAL_SEAL_GENERATION_INFO: &[u8] = b"warren/exit/multihop-x25519/generation/v1";

/// HKDF info prefix of the ML-KEM-768 seal key IKM of generation 1 and later,
/// the sibling of [`CLASSICAL_SEAL_GENERATION_INFO`].
#[cfg(feature = "pq-hpke")]
const PQ_SEAL_GENERATION_INFO: &[u8] = b"warren/exit/multihop-mlkem768/generation/v1";

/// Length of a seal key IKM, the HKDF output a seal key is derived from.
const SEAL_IKM_LEN: usize = 32;

fn generation_ikm(signing_key: &SigningKey, prefix: &[u8], generation: u32) -> [u8; SEAL_IKM_LEN] {
    let mut info = Vec::with_capacity(prefix.len() + 4);
    info.extend_from_slice(prefix);
    info.extend_from_slice(&generation.to_be_bytes());
    let hk = Hkdf::<Sha256>::new(None, &signing_key.to_bytes());
    let mut ikm = [0u8; SEAL_IKM_LEN];
    hk.expand(&info, &mut ikm)
        .expect("HKDF-Expand 32 bytes always succeeds with sha256");
    ikm
}

/// The X25519 seal key IKM of `generation` of an exit's seal keys, to feed
/// [`derive_x25519_keypair`]. Both seal keys rotate together: the classical
/// key is the X25519 half of the post-quantum one, so a generation names
/// both. Generation 0 is [`derive_x25519_ikm_from_ed25519`].
#[must_use]
pub fn derive_classical_seal_ikm(signing_key: &SigningKey, generation: u32) -> [u8; SEAL_IKM_LEN] {
    if generation == 0 {
        return derive_x25519_ikm_from_ed25519(signing_key);
    }
    generation_ikm(signing_key, CLASSICAL_SEAL_GENERATION_INFO, generation)
}

/// The X-Wing recipient secret and the ML-KEM-768 encapsulation key of
/// `generation` of an exit's seal keys. Generation 0 is
/// [`derive_exit_xwing_from_identity`].
///
/// # Errors
///
/// Propagates [`MultihopExitError::IkmTooShort`] from [`derive_x25519_keypair`]
/// (not reachable here: the derived IKM is always 32 bytes).
#[cfg(feature = "pq-hpke")]
pub fn derive_pq_seal_keys(
    signing_key: &SigningKey,
    generation: u32,
) -> Result<(warrenguard_multihop::XWingRecipientSecretKey, Vec<u8>), MultihopExitError> {
    if generation == 0 {
        return derive_exit_xwing_from_identity(signing_key);
    }
    let (x_privkey, _x_pubkey) =
        derive_x25519_keypair(&derive_classical_seal_ikm(signing_key, generation))?;
    let mlkem_ikm = generation_ikm(signing_key, PQ_SEAL_GENERATION_INFO, generation);
    let (secret, public) =
        warrenguard_multihop::derive_exit_xwing_recipient(&x_privkey, &mlkem_ikm);
    Ok((secret, public.mlkem768_ek_bytes()))
}

/// Generous cap on NEW HPKE session derivations per second across the
/// whole exit: a DoS backstop. Each cache miss runs an X25519 KEM decap,
/// and an unauthenticated peer can otherwise drive one decap per frame by
/// rotating `encapsulated_key`. Set far above any legitimate connect/rekey
/// rate so it only bites a flood; established sessions (cache hits) and the
/// per-connection setup gate (allowlist) are unaffected. The burst lets a
/// reconnect storm through while still bounding sustained CPU.
const SESSION_CREATE_RATE_PER_SEC: f64 = 500.0;
const SESSION_CREATE_BURST: f64 = 1000.0;

/// Share of the exit-wide creation budget one connection's data pump may
/// spend. An admitted client derives a new session on a rekey, and a `/v1`
/// client on the first frame after a silence longer than the cache TTL:
/// a few per minute. Without this share, one admitted client sending
/// frames under random keys spends the whole exit-wide budget and every
/// other client's setup is dropped while it sends.
const CONN_SESSION_CREATE_RATE_PER_SEC: f64 = 1.0;
const CONN_SESSION_CREATE_BURST: f64 = 16.0;

/// The part of the session-creation budget one connection's data pump owns,
/// spent before the exit-wide one so a connection past its share takes
/// nothing from the others.
struct ConnCreateBudget(TokenBucket);

impl ConnCreateBudget {
    fn new() -> Self {
        Self(TokenBucket::new(
            CONN_SESSION_CREATE_RATE_PER_SEC,
            CONN_SESSION_CREATE_BURST,
            Instant::now(),
        ))
    }
}

/// Minimal token bucket for the session-creation DoS backstop. Refills
/// continuously at `rate_per_sec`, capped at `capacity`.
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    rate_per_sec: f64,
    capacity: f64,
}

impl TokenBucket {
    fn new(rate_per_sec: f64, capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
            rate_per_sec,
            capacity,
        }
    }

    /// Try to consume one token. Returns `false` (caller drops the work)
    /// when the bucket is empty.
    fn try_take(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Takes one creation token: from the connection's `budget` first when there
/// is one, then from the exit-wide `bucket`. A connection past its share is
/// refused without touching the exit-wide budget.
fn take_create_token(
    bucket: &mut TokenBucket,
    budget: Option<&mut ConnCreateBudget>,
    now: Instant,
) -> bool {
    if let Some(budget) = budget
        && !budget.0.try_take(now)
    {
        return false;
    }
    bucket.try_take(now)
}

/// A session-cache entry the lazy TTL sweep can age.
trait CachedSession {
    fn last_seen_at(&self) -> Instant;
    fn touch(&mut self, now: Instant);
}

impl CachedSession for SessionCacheEntry {
    fn last_seen_at(&self) -> Instant {
        self.last_seen_at
    }

    fn touch(&mut self, now: Instant) {
        self.last_seen_at = now;
    }
}

#[cfg(feature = "pq-hpke")]
impl CachedSession for PqSessionCacheEntry {
    fn last_seen_at(&self) -> Instant {
        self.last_seen_at
    }

    fn touch(&mut self, now: Instant) {
        self.last_seen_at = now;
    }
}

/// Drops the entries of a session cache idle for `ttl`, walking the map only
/// when a `ttl` has passed since the previous walk.
///
/// Every datagram of every connection looks its session up under the
/// exit-wide cache lock, and a peer rotating `encapsulated_key` fills the map
/// up to the create budget. Walking on every lookup would make each packet pay
/// for the whole map. Walking once per `ttl` keeps a lookup O(1) and still bounds
/// the map to what was seen in the last two TTLs; [`live_entry`] keeps an
/// entry that expired between two walks from being served.
fn sweep_if_due<E: CachedSession>(
    map: &mut HashMap<EncapsulatedKeyBytes, E>,
    last_sweep: &mut Option<Instant>,
    now: Instant,
    ttl: Duration,
) {
    if last_sweep.is_some_and(|t| now.saturating_duration_since(t) < ttl) {
        return;
    }
    *last_sweep = Some(now);
    map.retain(|_, entry| now.saturating_duration_since(entry.last_seen_at()) < ttl);
}

/// The entry for `key` if it was seen within `ttl`, refreshed to `now`. An
/// expired entry the sweep has not reclaimed yet counts as absent.
fn live_entry<'a, E: CachedSession>(
    map: &'a mut HashMap<EncapsulatedKeyBytes, E>,
    key: &EncapsulatedKeyBytes,
    now: Instant,
    ttl: Duration,
) -> Option<&'a mut E> {
    match map.get_mut(key) {
        Some(entry) if now.saturating_duration_since(entry.last_seen_at()) < ttl => {
            entry.touch(now);
            Some(entry)
        }
        _ => None,
    }
}

struct SessionCacheState {
    map: HashMap<EncapsulatedKeyBytes, SessionCacheEntry>,
    /// When [`sweep_if_due`] last walked `map`.
    last_sweep: Option<Instant>,
    /// Rate limiter on NEW session derivations (decaps). Kept under the
    /// same lock as the map so a miss is gated atomically with the build.
    create_bucket: TokenBucket,
}

/// Cache of `ExitSession`s keyed by encapsulated key, shared across all
/// QUIC connections served by one exit. The cache lets a single physical
/// QUIC connection drive multiple sequential rekey epochs and lets the
/// same client reconnect on top of an existing HPKE setup without
/// repaying the KEM ECDH on every QUIC handshake.
///
/// Entries are kept alive for [`SESSION_CACHE_TTL`] after their last
/// access; an expired entry is never served, and [`sweep_if_due`] reclaims
/// it at most one TTL later. This bounds memory at the sessions seen in
/// the last two TTLs, which on a heavy client comes out to two (current +
/// just-rekeyed old), and on an idle client comes out to one.
struct SessionCache {
    inner: Mutex<SessionCacheState>,
    ttl: Duration,
}

struct SessionCacheEntry {
    session: Arc<ExitSession>,
    /// Anti-replay window shared by every QUIC connection that drives
    /// this HPKE session (a hostile relay can open a fresh connection
    /// and replay captured frames; legitimately bonded connections also
    /// share one monotonic seq). Scoping it to the cache entry rather
    /// than to a connection is what closes the cross-connection replay:
    /// a `(epoch, seq)` accepted on any connection is rejected on all
    /// others sharing the same `encapsulated_key`.
    ///
    /// Lifetime caveat: the window dies with the cache entry, which stops
    /// being served [`SESSION_CACHE_TTL`] after the last frame.
    /// Within that 5 s residue a deterministic post-TTL reconstruction
    /// (a cache miss rebuilds a byte-identical [`ExitSession`]) would
    /// get a fresh window and could re-accept an ancient replay. The TTL
    /// bounds that residue to the doctrine rekey-overlap window; a frame
    /// older than that is harmless (the client has long moved on). A bound
    /// connection is not exposed to it: it pins the window of every key it
    /// accepts for its own lifetime (`binding::AcceptedKeys`).
    ///
    /// The `/v2` equivalent entry does not rely on frame traffic alone: a
    /// live connection's `serve_pq_datagram_pump` keepalive refreshes it
    /// within the TTL (see [`PqSessionCache::refresh`]), so this residual
    /// case never arises while the connection is up. Memory stays bounded
    /// because only entries backed by a live connection get refreshed, and
    /// keeping the window alive for a live connection is strictly safer
    /// than letting it die and re-derive.
    replay_windows: Arc<Mutex<EpochReplayWindows>>,
    last_seen_at: Instant,
}

/// Handle returned by [`SessionCache::get_or_insert`]: the HPKE session
/// plus the anti-replay window shared across every connection driving
/// that session. The two are looked up together so the replay check is
/// always performed against the session-scoped window, never a
/// connection-local one.
struct SessionHandle {
    session: Arc<ExitSession>,
    replay_windows: Arc<Mutex<EpochReplayWindows>>,
}

impl SessionCache {
    fn new() -> Self {
        Self::with_ttl(SESSION_CACHE_TTL)
    }

    fn with_ttl(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(SessionCacheState {
                map: HashMap::new(),
                last_sweep: None,
                create_bucket: TokenBucket::new(
                    SESSION_CREATE_RATE_PER_SEC,
                    SESSION_CREATE_BURST,
                    Instant::now(),
                ),
            }),
            ttl,
        }
    }

    /// Get or insert a session keyed by `encapsulated_key`. Refreshes
    /// `last_seen_at` on every hit so a steady stream of traffic for one
    /// session keeps it indefinitely, while a session paused for
    /// [`Self::ttl`] counts as a miss (and is rebuilt).
    ///
    /// A cache MISS additionally consumes a token from the per-second
    /// session-creation budget before running `build` (the HPKE decap);
    /// when the budget is exhausted the frame is dropped with
    /// [`MultihopError::SessionCreateRateLimited`] instead of burning CPU.
    /// A data pump passes its connection's `budget`, spent first, so one
    /// connection cannot empty the exit-wide budget.
    fn get_or_insert(
        &self,
        encapsulated_key: &EncapsulatedKeyBytes,
        budget: Option<&mut ConnCreateBudget>,
        build: impl FnOnce() -> Result<ExitSession, warrenguard_multihop::MultihopError>,
    ) -> Result<SessionHandle, warrenguard_multihop::MultihopError> {
        self.get_or_insert_at(encapsulated_key, budget, build, Instant::now())
    }

    /// [`Self::get_or_insert`] at an explicit `now`, so tests drive the TTL
    /// without sleeping.
    ///
    /// `build` (the KEM decapsulation) runs with the cache unlocked: every
    /// datagram of every connection looks its session up under this lock.
    fn get_or_insert_at(
        &self,
        encapsulated_key: &EncapsulatedKeyBytes,
        budget: Option<&mut ConnCreateBudget>,
        build: impl FnOnce() -> Result<ExitSession, warrenguard_multihop::MultihopError>,
        now: Instant,
    ) -> Result<SessionHandle, warrenguard_multihop::MultihopError> {
        {
            let mut guard = self.inner.lock();
            let ttl = self.ttl;
            let state = &mut *guard;
            sweep_if_due(&mut state.map, &mut state.last_sweep, now, ttl);
            if let Some(existing) = live_entry(&mut state.map, encapsulated_key, now, ttl) {
                return Ok(SessionHandle {
                    session: existing.session.clone(),
                    replay_windows: existing.replay_windows.clone(),
                });
            }
            if !take_create_token(&mut state.create_bucket, budget, now) {
                return Err(warrenguard_multihop::MultihopError::SessionCreateRateLimited);
            }
        }
        let built = Arc::new(build()?);
        let mut guard = self.inner.lock();
        let ttl = self.ttl;
        // Another connection may have built the same key meanwhile: the entry
        // already in the map wins, so every connection shares one replay
        // window per key.
        if let Some(existing) = live_entry(&mut guard.map, encapsulated_key, now, ttl) {
            return Ok(SessionHandle {
                session: existing.session.clone(),
                replay_windows: existing.replay_windows.clone(),
            });
        }
        let replay_windows = Arc::new(Mutex::new(EpochReplayWindows::default()));
        guard.map.insert(
            *encapsulated_key,
            SessionCacheEntry {
                session: built.clone(),
                replay_windows: replay_windows.clone(),
                last_seen_at: now,
            },
        );
        Ok(SessionHandle {
            session: built,
            replay_windows,
        })
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.inner.lock().map.len()
    }
}

/// Post-quantum (`/v2` X-Wing) analogue of [`SessionCache`], keyed by the same
/// 32-byte `encapsulated_key` (`ct_X`) so the shared cross-connection anti-replay
/// window semantics are identical. The one structural difference is load-bearing:
/// a [`PqExitSession`] can be BUILT only from a setup/rekey frame (which carries
/// the 1088-byte `pq_ct` to decapsulate); a steady-state DATA frame carries an
/// empty `pq_ct`, so it can only LOOK UP an already-established session, never
/// rebuild one. Hence [`Self::establish_or_get`] (setup/rekey) and [`Self::get`]
/// (data) are split, unlike the classical rebuild-on-miss `get_or_insert`.
#[cfg(feature = "pq-hpke")]
struct PqSessionCacheEntry {
    session: Arc<PqExitSession>,
    replay_windows: Arc<Mutex<EpochReplayWindows>>,
    last_seen_at: Instant,
}

#[cfg(feature = "pq-hpke")]
struct PqSessionCacheState {
    map: HashMap<EncapsulatedKeyBytes, PqSessionCacheEntry>,
    last_sweep: Option<Instant>,
    create_bucket: TokenBucket,
}

#[cfg(feature = "pq-hpke")]
pub(crate) struct PqSessionCache {
    inner: Mutex<PqSessionCacheState>,
    ttl: Duration,
}

#[cfg(feature = "pq-hpke")]
struct PqSessionHandle {
    session: Arc<PqExitSession>,
    replay_windows: Arc<Mutex<EpochReplayWindows>>,
}

#[cfg(feature = "pq-hpke")]
impl PqSessionCache {
    fn new() -> Self {
        Self::with_ttl(SESSION_CACHE_TTL)
    }

    fn with_ttl(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(PqSessionCacheState {
                map: HashMap::new(),
                last_sweep: None,
                create_bucket: TokenBucket::new(
                    SESSION_CREATE_RATE_PER_SEC,
                    SESSION_CREATE_BURST,
                    Instant::now(),
                ),
            }),
            ttl,
        }
    }

    /// Establish (setup/rekey frame, `pq_ct` present) or return the cached PQ
    /// session for `encapsulated_key`. A cache miss runs `build`, the X-Wing
    /// decapsulation (gated by the shared DoS budget, since decap is the
    /// expensive step an unauthenticated peer could otherwise drive by
    /// rotating `encapsulated_key`).
    ///
    /// # Errors
    ///
    /// - [`MultihopError::SessionCreateRateLimited`] if the create budget is spent.
    /// - Propagates the decapsulation failures of `build`.
    fn establish_or_get_by(
        &self,
        encapsulated_key: &EncapsulatedKeyBytes,
        budget: Option<&mut ConnCreateBudget>,
        build: impl FnOnce() -> Result<PqExitSession, MultihopError>,
    ) -> Result<PqSessionHandle, MultihopError> {
        self.establish_or_get_by_at(encapsulated_key, budget, build, Instant::now())
    }

    /// [`Self::establish_or_get_by`] with one key, as the tests drive it.
    #[cfg(test)]
    fn establish_or_get(
        &self,
        encapsulated_key: &EncapsulatedKeyBytes,
        pq_ct: &[u8],
        exit_id: ExitId,
        secret: &XWingRecipientSecretKey,
        budget: Option<&mut ConnCreateBudget>,
    ) -> Result<PqSessionHandle, MultihopError> {
        self.establish_or_get_at(
            encapsulated_key,
            pq_ct,
            exit_id,
            secret,
            budget,
            Instant::now(),
        )
    }

    /// [`Self::establish_or_get`] at an explicit `now`.
    #[cfg(test)]
    fn establish_or_get_at(
        &self,
        encapsulated_key: &EncapsulatedKeyBytes,
        pq_ct: &[u8],
        exit_id: ExitId,
        secret: &XWingRecipientSecretKey,
        budget: Option<&mut ConnCreateBudget>,
        now: Instant,
    ) -> Result<PqSessionHandle, MultihopError> {
        self.establish_or_get_by_at(
            encapsulated_key,
            budget,
            || PqExitSession::new(secret, encapsulated_key, pq_ct, exit_id),
            now,
        )
    }

    /// [`Self::establish_or_get_by`] at an explicit `now`. `build` runs with
    /// the cache unlocked, as in [`SessionCache::get_or_insert_at`].
    fn establish_or_get_by_at(
        &self,
        encapsulated_key: &EncapsulatedKeyBytes,
        budget: Option<&mut ConnCreateBudget>,
        build: impl FnOnce() -> Result<PqExitSession, MultihopError>,
        now: Instant,
    ) -> Result<PqSessionHandle, MultihopError> {
        {
            let mut guard = self.inner.lock();
            let ttl = self.ttl;
            let state = &mut *guard;
            sweep_if_due(&mut state.map, &mut state.last_sweep, now, ttl);
            if let Some(existing) = live_entry(&mut state.map, encapsulated_key, now, ttl) {
                return Ok(PqSessionHandle {
                    session: existing.session.clone(),
                    replay_windows: existing.replay_windows.clone(),
                });
            }
            if !take_create_token(&mut state.create_bucket, budget, now) {
                return Err(MultihopError::SessionCreateRateLimited);
            }
        }
        let session = Arc::new(build()?);
        let mut guard = self.inner.lock();
        let ttl = self.ttl;
        if let Some(existing) = live_entry(&mut guard.map, encapsulated_key, now, ttl) {
            return Ok(PqSessionHandle {
                session: existing.session.clone(),
                replay_windows: existing.replay_windows.clone(),
            });
        }
        let replay_windows = Arc::new(Mutex::new(EpochReplayWindows::default()));
        guard.map.insert(
            *encapsulated_key,
            PqSessionCacheEntry {
                session: session.clone(),
                replay_windows: replay_windows.clone(),
                last_seen_at: now,
            },
        );
        Ok(PqSessionHandle {
            session,
            replay_windows,
        })
    }

    /// Look up an already-established PQ session (steady-state DATA frame, empty
    /// `pq_ct`). A miss returns `None`: the frame is dropped, since the session
    /// cannot be rebuilt without the `pq_ct` only a setup/rekey frame carries.
    fn get(&self, encapsulated_key: &EncapsulatedKeyBytes) -> Option<PqSessionHandle> {
        self.get_at(encapsulated_key, Instant::now())
    }

    /// [`Self::get`] at an explicit `now`.
    fn get_at(
        &self,
        encapsulated_key: &EncapsulatedKeyBytes,
        now: Instant,
    ) -> Option<PqSessionHandle> {
        let mut guard = self.inner.lock();
        let ttl = self.ttl;
        let state = &mut *guard;
        sweep_if_due(&mut state.map, &mut state.last_sweep, now, ttl);
        let existing = live_entry(&mut state.map, encapsulated_key, now, ttl)?;
        Some(PqSessionHandle {
            session: existing.session.clone(),
            replay_windows: existing.replay_windows.clone(),
        })
    }

    /// Bump `last_seen_at` for an already-established entry so the lazy TTL
    /// sweep does not reclaim it, without creating a new entry and without
    /// touching the create-rate budget. Used by the per-connection keepalive
    /// in `serve_pq_datagram_pump` to keep a live `/v2` connection's session
    /// warm through an idle gap: unlike `get`, this is not driven by frame
    /// traffic, so it does not depend on the client sending anything.
    ///
    /// Returns whether `encapsulated_key` had a live entry to refresh.
    fn refresh(&self, encapsulated_key: &EncapsulatedKeyBytes) -> bool {
        self.refresh_at(encapsulated_key, Instant::now())
    }

    /// [`Self::refresh`] at an explicit `now`.
    fn refresh_at(&self, encapsulated_key: &EncapsulatedKeyBytes, now: Instant) -> bool {
        let mut guard = self.inner.lock();
        let ttl = self.ttl;
        let state = &mut *guard;
        sweep_if_due(&mut state.map, &mut state.last_sweep, now, ttl);
        live_entry(&mut state.map, encapsulated_key, now, ttl).is_some()
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.inner.lock().map.len()
    }
}

/// Drive the multihop accept loop on `endpoint`, echoing every sealed
/// payload back to the client through the reverse-direction HPKE
/// exporter.
///
/// This is the loopback / bench variant: no TUN, no SNAT, no upstream
/// traffic. It exists so the multihop pipeline can be exercised
/// end-to-end with iperf3 over the QUIC tunnel without requiring root
/// or a Linux kernel TUN device. The production TUN-bridged variant is
/// [`serve_multihop_with_tun_and_daita`].
///
/// The function returns when `endpoint.accept()` yields `None` (i.e. the
/// endpoint has been closed) or when an unrecoverable error is raised
/// at the per-connection level. Per-datagram crypto failures are
/// counted in tracing logs but do not break the loop, mirroring the
/// behaviour of the existing `warren-relay` accept path.
///
/// # Errors
///
/// - [`MultihopExitError::EndpointClosed`] if `accept()` returns `None`.
pub async fn serve_multihop_echo(
    endpoint: Endpoint,
    exit_x25519_privkey: WarrenKemPrivateKey,
    exit_id: ExitId,
) -> Result<(), MultihopExitError> {
    let cache = Arc::new(SessionCache::new());
    let privkey = Arc::new(exit_x25519_privkey);

    while let Some(incoming) = endpoint.accept().await {
        let cache = cache.clone();
        let privkey = privkey.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "multihop incoming handshake failed");
                    return;
                }
            };
            serve_one_connection_echo(conn, privkey, exit_id, cache).await;
        });
    }
    Err(MultihopExitError::EndpointClosed)
}

async fn serve_one_connection_echo(
    conn: Connection,
    privkey: Arc<WarrenKemPrivateKey>,
    exit_id: ExitId,
    cache: Arc<SessionCache>,
) {
    let mut reverse_seq = 0u64;
    let mut create_budget = ConnCreateBudget::new();
    loop {
        let datagram = match conn.read_datagram().await {
            Ok(d) => d,
            Err(_) => return,
        };
        let frame = match decode_frame(&datagram) {
            Ok(f) => f,
            Err(_) => continue,
        };
        if frame.exit_id != exit_id {
            continue;
        }
        let session =
            match cache.get_or_insert(&frame.encapsulated_key, Some(&mut create_budget), || {
                ExitSession::new(&privkey, &frame.encapsulated_key, exit_id)
            }) {
                Ok(h) => h.session,
                Err(_) => continue,
            };
        let plaintext = match session.open(&frame) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let response = match session.seal_response(&plaintext, frame.epoch, reverse_seq) {
            Ok(r) => r,
            Err(_) => continue,
        };
        reverse_seq = reverse_seq.saturating_add(1);
        let bytes = match encode_frame(&response) {
            Ok(b) => b,
            Err(_) => continue,
        };
        match conn.send_datagram(bytes.into()) {
            Ok(()) => {}
            // Transient PMTU dip: drop the echo, keep serving.
            Err(SendDatagramError::TooLarge) => {}
            Err(_) => return,
        }
    }
}

/// Shared slot holding the latest installed `(ExitSession, epoch)` for
/// a connection. Seeded from the completed setup, mutated by the RX pump on
/// each accepted frame (rekey), read by the TX pump before each reverse seal.
type SharedCurrentSession = Arc<Mutex<(Arc<ExitSession>, u32)>>;

/// Post-quantum counterpart of [`SharedCurrentSession`] (`/v2` X-Wing session).
#[cfg(feature = "pq-hpke")]
type SharedPqCurrentSession = Arc<Mutex<(Arc<PqExitSession>, u32)>>;

/// A drain advisory broadcast to every live multi-hop connection on this
/// exit when the backend marks the exit for maintenance (the heartbeat
/// `drain` directive). ADR 36 "smooth exit maintenance": the soft,
/// HPKE-sealed signal that lets each client make-before-break onto another
/// exit BEFORE the hard `deadline_unix_secs` close. Process-wide: one
/// `watch::Sender` in the exit feeds every per-connection drain emitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainAdvisory {
    /// Unix seconds after which a still-attached connection is hard-closed
    /// with [`WARREN_MH_DRAINING`] as a backstop. Carried verbatim to the
    /// client so it can schedule its own jittered migration before then.
    pub deadline_unix_secs: u64,
    /// Opaque reason carried verbatim to the client (0 = scheduled
    /// maintenance). Never a destination hint (anti-herding, ADR 36 §7).
    pub reason_code: u8,
}

/// How often each connection re-seals and re-sends its soft `ExitDraining`
/// advisory until the deadline. QUIC datagrams are unreliable, so a single
/// emit can be lost; re-emitting every few seconds bounds the worst-case
/// notice the client loses to one interval. A control message is tiny, so
/// the bandwidth cost is negligible even across a full exit's fleet.
const DRAIN_REEMIT_INTERVAL: Duration = Duration::from_secs(3);

/// Current wall-clock as unix seconds, saturating to 0 before the epoch
/// (never in practice). Used to compare against an absolute drain deadline.
fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Spawn the per-connection drain emitter (ADR 36 soft in-band signal).
///
/// It parks on `drain_rx` until the exit publishes a [`DrainAdvisory`]
/// (`None` -> `Some`), then has `seal_current` seal an
/// [`WarrenControlMessage::ExitDraining`] with this connection's CURRENT
/// session (so it rides any rekey transparently, like the DAITA timer) and
/// emits it as a downlink datagram, re-emitting every
/// [`DRAIN_REEMIT_INTERVAL`] until the deadline. `seal_current` is the only
/// version-specific part: `/v1` and `/v2` sessions seal and frame
/// differently (and a `/v2` session gets an emitter only when the deployer
/// turned [`ExitTerminateCtx::with_v2_drain_signal`] on). At the deadline it
/// hard-closes the connection with [`WARREN_MH_DRAINING`] as a backstop for
/// any client that did not migrate. If the advisory is withdrawn before the
/// deadline (operator `undrain`, `Some` -> `None`) the emitter returns
/// WITHOUT closing, so a cancelled maintenance never tears a tunnel down.
///
/// Returns `None` when no `drain_rx` is wired (bench/test/standalone
/// entry points), so callers can skip the abort bookkeeping.
fn spawn_drain_emitter<F>(
    drain_rx: Option<watch::Receiver<Option<DrainAdvisory>>>,
    seal_current: F,
    reverse_seq: Arc<AtomicU64>,
    conn: Connection,
) -> Option<tokio::task::JoinHandle<()>>
where
    F: Fn(&[u8], u64) -> Option<Vec<u8>> + Send + 'static,
{
    let mut drain_rx = drain_rx?;
    Some(tokio::spawn(async move {
        let encode_adv = |adv: DrainAdvisory| {
            encode_control(&WarrenControlMessage::ExitDraining {
                deadline_unix_secs: adv.deadline_unix_secs,
                reason_code: adv.reason_code,
            })
        };
        // Park until an advisory is published. `borrow_and_update` marks
        // the current value seen so the next `changed()` only fires on a
        // genuine transition. A connection that arrives mid-drain reads
        // `Some` immediately and emits right away.
        let mut advisory = loop {
            if let Some(adv) = *drain_rx.borrow_and_update() {
                break adv;
            }
            if drain_rx.changed().await.is_err() {
                return; // exit shutting down: sender dropped.
            }
        };
        let mut plaintext = match encode_adv(advisory) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "drain: failed to encode ExitDraining; no soft signal");
                return;
            }
        };
        loop {
            let seq = reverse_seq.fetch_add(1, Ordering::AcqRel);
            if let Some(bytes) = seal_current(&plaintext, seq) {
                // Best-effort: a transient PMTU dip can make even a tiny
                // control frame momentarily TooLarge; the next re-emit
                // retries. A hard send error means the conn is gone, so stop.
                match conn.send_datagram(bytes.into()) {
                    Ok(()) | Err(SendDatagramError::TooLarge) => {}
                    Err(_) => return,
                }
            }
            let now = unix_now_secs();
            if now >= advisory.deadline_unix_secs {
                break;
            }
            let remaining = Duration::from_secs(advisory.deadline_unix_secs - now);
            let nap = DRAIN_REEMIT_INTERVAL.min(remaining);
            tokio::select! {
                _ = tokio::time::sleep(nap) => {}
                // Operator withdrew or RE-PUBLISHED the drain: re-read.
                changed = drain_rx.changed() => {
                    if changed.is_err() {
                        return; // sender dropped (exit shutdown).
                    }
                    match *drain_rx.borrow_and_update() {
                        // Undrain (cancelled maintenance): do NOT hard-close.
                        None => return,
                        // Re-publish with a changed deadline/reason (e.g. the
                        // operator EXTENDS the window): re-arm on the new
                        // advisory so the hard-close honours the latest
                        // deadline and the next emit carries it, instead of
                        // closing at the stale one.
                        Some(new_adv) if new_adv != advisory => {
                            advisory = new_adv;
                            match encode_adv(advisory) {
                                Ok(p) => plaintext = p,
                                Err(e) => {
                                    tracing::warn!(error = %e, "drain: re-encode failed");
                                    return;
                                }
                            }
                        }
                        // Same advisory republished: keep going unchanged.
                        Some(_) => {}
                    }
                }
            }
        }
        // Deadline reached: backstop hard-close. The client should already
        // have migrated off the soft advisory; this only catches stragglers.
        conn.close(VarInt::from_u32(WARREN_MH_DRAINING), &[]);
    }))
}

/// Drain-emitter sealer for a `/v1` connection: the latest classical session
/// (a rekey replaces it) and the classical frame encoding.
fn seal_current_v1(current: SharedCurrentSession) -> impl Fn(&[u8], u64) -> Option<Vec<u8>> {
    move |plaintext, seq| {
        let (session, epoch) = current.lock().clone();
        let frame = session
            .seal_response(plaintext, epoch, seq)
            .map_err(|e| tracing::trace!(error = %e, "drain: seal_response failed"))
            .ok()?;
        encode_frame(&frame)
            .map_err(|e| tracing::trace!(error = %e, "drain: encode_frame failed"))
            .ok()
    }
}

/// Answer a rekey bootstrap on a bound connection (an empty uplink frame,
/// which a client sends only while the exit has not acknowledged its newest
/// epoch) with one cover frame sealed under the connection's current epoch,
/// when the bootstrap's epoch is that epoch. The client reads any frame of an
/// epoch as the exit's acknowledgement and drops the cover frame, so a
/// session with no downlink traffic still completes its rekey. Every resent
/// bootstrap is answered, so a lost answer costs one resend interval.
fn ack_epoch_bootstrap(
    is_current_epoch: bool,
    seal_current: &impl Fn(&[u8], u64) -> Option<Vec<u8>>,
    reverse_seq: &AtomicU64,
    conn: &Connection,
) {
    if !is_current_epoch {
        return;
    }
    let seq = reverse_seq.fetch_add(1, Ordering::AcqRel);
    if let Some(bytes) = seal_current(&[DAITA_DUMMY_FIRST_BYTE], seq) {
        let _ = conn.send_datagram(bytes.into());
    }
}

/// Drain-emitter sealer for a `/v2` connection: the latest X-Wing session and
/// the `/v2` frame encoding, which the post-quantum client decodes like any
/// other downlink datagram.
#[cfg(feature = "pq-hpke")]
fn seal_current_v2(current: SharedPqCurrentSession) -> impl Fn(&[u8], u64) -> Option<Vec<u8>> {
    move |plaintext, seq| {
        let (session, epoch) = current.lock().clone();
        let frame = session
            .seal_response(plaintext, epoch, seq)
            .map_err(|e| tracing::trace!(error = %e, "drain: v2 seal_response failed"))
            .ok()?;
        encode_frame_v2(&frame)
            .map_err(|e| tracing::trace!(error = %e, "drain: encode_frame_v2 failed"))
            .ok()
    }
}

/// Upper bound on bonded downlink channels per assigned IP. Generous
/// vs the client-side bonding cap (8): the overlap window of a sticky
/// reconnect can briefly hold both the dying and the fresh generation.
const MAX_SENDERS_PER_IP: usize = 16;

/// Interval between two looks at a predecessor during the sticky-IP
/// takeover re-check.
const TAKEOVER_STALE_RECHECK: Duration = Duration::from_millis(2000);

/// When the re-check takes its first look, before the rounds of
/// [`TAKEOVER_STALE_RECHECK`]. A two-hop client whose relay was killed
/// rebuilds its bond through the relay's next process within a fraction of a
/// second and keeps its address, while the exit still holds the dead legs:
/// no close reaches it through a dead relay. Until a look marks them
/// replaced, every flow the exit has not learned (ICMP, a new connection) is
/// spread over the dead legs too, and lost. This look only marks: a
/// predecessor its QUIC peer has not spoken through since the takeover takes
/// no new flow until it is heard again, keeps the flows it owns, and is
/// never evicted here. 300 ms covers a predecessor that acknowledges the
/// exit's packets within a round trip of up to about 250 ms; a slower live
/// one is out of the share of new flows until the next look, 2 s later.
const TAKEOVER_FIRST_LOOK: Duration = Duration::from_millis(300);

/// How many looks the re-check takes before it is allowed to convict a
/// predecessor on silence alone. The window must outlast the longest silence
/// a live client connection can hold, which is the client's idle timeout:
/// under idle cover, the client default, a connection runs no keep-alive,
/// and an idle bonded leg's next packet is a cover dummy or a path-health
/// probe that can come 15 to 20 s later. Every connect makes the legs of one
/// bond each other's predecessors, so a shorter window convicts live legs at
/// every connect. A predecessor whose connection is already closed is
/// evicted on the first look regardless, which is the common shape of a
/// reconnect, and one abandoned without a close is closed by its own idle
/// timer within the window (the 2026-07-16 shape).
const TAKEOVER_STALE_ROUNDS: u32 = 13;

const _: () = assert!(
    TAKEOVER_STALE_RECHECK.as_secs() * TAKEOVER_STALE_ROUNDS as u64
        > warrenguard_transport_core::CLIENT_MAX_IDLE_TIMEOUT_SECS,
    "the takeover silence window must outlast a live client's longest silence"
);

/// Interval between two rounds of the permanent downlink patrol. Matched to
/// the client keep-alive cadence (`CLIENT_KEEP_ALIVE_INTERVAL_SECS`, 5 s) so
/// every round of a live owner that runs one contains a keep-alive, and deliberately
/// slower than the takeover re-check: the patrol sweeps every shared slot on
/// the node instead of one address, and nothing about it is latency
/// critical (a reconnect is served by the takeover path, which keeps its
/// own 2 s cadence).
const PATROL_INTERVAL: Duration = Duration::from_secs(5);

/// Consecutive patrol rounds a sender must stay silent at BOTH levels
/// before the patrol convicts it. The product with the interval (25 s) is
/// the client's idle timeout, the longest silence a live client connection
/// can hold whether it runs a keep-alive or idle cover, and it still bounds
/// a dead sender's life two orders of magnitude below the tens of minutes
/// one survived in production.
const PATROL_SILENT_ROUNDS: u32 = 5;

const _: () = assert!(
    PATROL_INTERVAL.as_secs() * PATROL_SILENT_ROUNDS as u64
        >= warrenguard_transport_core::CLIENT_MAX_IDLE_TIMEOUT_SECS,
    "the patrol's silence window must cover a live client's longest silence"
);

/// Consecutive patrol rounds of APPLICATION silence past which a sender
/// sharing its address is COUNTED as stale (2 minutes). Nothing is ever
/// evicted on this reading: it is the only signal for the senders the
/// patrol is forbidden to convict, and a client legitimately idle for two
/// minutes is common.
const PATROL_STALE_ROUNDS: u32 = 24;

/// QUIC-level liveness of a downlink owner, read by the sticky-IP takeover
/// re-check. Application datagrams alone cannot tell a dead peer from an
/// idle one: a phone between requests, or a client between two 25 s egress
/// probes, sends nothing for seconds while its QUIC peer keeps ACKing and
/// keep-aliving. Counting what arrives from the peer at the UDP level, and
/// asking whether the connection has closed, separates them.
trait PeerLiveness: Send + Sync {
    /// UDP datagrams received from the peer on this connection so far.
    fn packets_from_peer(&self) -> u64;
    /// `true` once the connection is closed for good.
    fn is_closed(&self) -> bool;
    /// Closes the connection. Used when its channel is pushed out of a full
    /// slot: a connection left open after losing its downlink keeps its
    /// uplink, its address lease and the exit's per-connection state, which
    /// is how one identity could hold the exit with connections it no longer
    /// receives on.
    fn close(&self);
}

impl PeerLiveness for Connection {
    fn packets_from_peer(&self) -> u64 {
        self.stats().udp_rx.datagrams
    }
    fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }
    fn close(&self) {
        // Zero is the code every deployed client reads as a transient loss:
        // the evicted leg is redialed or dropped from the bond, never taken
        // for a policy refusal.
        Connection::close(self, VarInt::from_u32(0), &[]);
    }
}

/// One downlink channel of an assigned IP's fan-out, plus its optional
/// liveness handles. `activity` is a monotonic count of inbound datagrams
/// the owning connection's RX pump has read from its peer; the pump bumps
/// it lock-free on the hot path. `peer` reads the same connection at the
/// QUIC level, which is what keeps an application-idle owner from being
/// mistaken for a dead one. Both are `None` until the pump attaches them
/// (and on the plain channels the unit tests register).
struct Downlink {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    activity: Option<Arc<AtomicU64>>,
    peer: Option<Arc<dyn PeerLiveness>>,
    /// Set by the patrol once this sender has carried no application
    /// traffic for a whole stale window, cleared as soon as it carries
    /// some again. A stale sender keeps its registration (convicting a
    /// live-but-idle client is the 2026-08-02 black-hole) but stops
    /// taking a share of the downlink hash, because its channel is open
    /// and would swallow every flow that landed on it.
    stale: Arc<AtomicBool>,
    /// Set by a sticky-IP takeover re-check while this sender has carried
    /// nothing at any level (no application datagram, no QUIC packet) since
    /// a newcomer took its address, cleared as soon as it is heard again.
    /// A replaced sender takes no new flow, and a flow it learned goes to
    /// the first serving sender that carries it on its uplink; a flow no
    /// one else carries stays with it.
    replaced: Arc<AtomicBool>,
}

impl Downlink {
    fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }

    fn is_replaced(&self) -> bool {
        self.replaced.load(Ordering::Relaxed)
    }
}

/// One assigned IP's downlink fan-out: every live connection of the
/// owning client (bonded multi-connection sessions register one channel
/// each, all under the same sticky IP). Flows are pinned to one channel
/// by 5-tuple hash so per-flow ordering is preserved; non-TCP/UDP
/// packets fall back to round-robin.
struct RouteSlot<A> {
    senders: Vec<Downlink>,
    rr: std::sync::atomic::AtomicUsize,
    /// Learned flow ownership: canonical 5-tuple -> the bonded connection
    /// (downlink sender) whose uplink carried that flow. The downlink
    /// prefers this over the 5-tuple hash so two independent sessions
    /// sharing one sticky IP never receive each other's return packets.
    flows: HashMap<u64, tokio::sync::mpsc::Sender<Vec<u8>>>,
    /// Moved each time a takeover look replaces a sender of this address:
    /// every connection of the address then announces its flows again, so a
    /// flow the replaced sender had learned goes to the one carrying it.
    relearn: Arc<AtomicU64>,
    _addr: std::marker::PhantomData<A>,
}

impl<A> RouteSlot<A> {
    fn new(tx: tokio::sync::mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            senders: vec![Downlink {
                tx,
                activity: None,
                peer: None,
                stale: Arc::new(AtomicBool::new(false)),
                replaced: Arc::new(AtomicBool::new(false)),
            }],
            rr: std::sync::atomic::AtomicUsize::new(0),
            flows: HashMap::new(),
            relearn: Arc::new(AtomicU64::new(0)),
            _addr: std::marker::PhantomData,
        }
    }

    /// Records (from the uplink) that `key`'s flow is owned by `tx`.
    /// First-writer-wins: the first connection to carry a flow owns its
    /// downlink and keeps it, so a client that spreads one flow's uplink
    /// across several bonded connections still gets its reply on a single
    /// channel (no reordering). A departed owner is purged by
    /// [`RouteTable::unregister_if_owner`], which lets the flow be
    /// re-learned. Bounded by [`FLOW_TABLE_CAP_PER_IP`]: at the cap one
    /// existing entry is evicted (that flow then falls back to the hash
    /// until re-learned).
    fn note_flow(&mut self, key: u64, tx: &tokio::sync::mpsc::Sender<Vec<u8>>) {
        if let Some(owner) = self.flows.get(&key) {
            // A sender a newcomer replaced keeps a flow only until a serving
            // sender carries it: the restarted client reusing its old
            // 5-tuple (its forwarded port towards the same peer) gets its
            // replies, not the connection it left behind.
            let owner_replaced = self
                .senders
                .iter()
                .any(|d| d.tx.same_channel(owner) && d.is_replaced());
            let carrier_serves = self
                .senders
                .iter()
                .any(|d| d.tx.same_channel(tx) && !d.is_replaced() && !d.is_stale());
            if !(owner_replaced && carrier_serves) {
                return;
            }
            self.flows.insert(key, tx.clone());
            return;
        }
        if self.flows.len() >= FLOW_TABLE_CAP_PER_IP
            && let Some(&victim) = self.flows.keys().next()
        {
            self.flows.remove(&victim);
        }
        self.flows.insert(key, tx.clone());
    }
}

/// A predecessor route captured for the sticky-IP takeover re-check: its
/// downlink channel plus both liveness readings taken at snapshot time. The
/// re-check convicts it only if NEITHER has moved by the end of the window,
/// or if its connection has closed.
struct PredecessorSnapshot {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    activity: Arc<AtomicU64>,
    activity_seen: u64,
    peer: Option<Arc<dyn PeerLiveness>>,
    peer_packets_seen: u64,
    /// The predecessor's [`Downlink::replaced`], which each look publishes.
    replaced: Arc<AtomicBool>,
}

/// The handles of one judgeable downlink sender, cloned out of the route
/// map under a short lock. The patrol then reads the QUIC connection with
/// the map UNLOCKED: that read takes the connection's own lock, and an
/// eviction re-takes the map's, which is a plain non-reentrant
/// `parking_lot::Mutex`.
struct PatrolCandidate {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    activity: Arc<AtomicU64>,
    peer: Arc<dyn PeerLiveness>,
    /// Shared with the live [`Downlink`], so publishing the verdict costs
    /// no second pass over the map.
    stale: Arc<AtomicBool>,
}

/// What the patrol remembers about one downlink sender between two rounds.
///
/// The two silences are tracked apart on purpose. Application silence is
/// what names a black-holed sender, QUIC silence is the only thing allowed
/// to convict one, and the two diverge exactly in the case the patrol must
/// get right: a client gone from behind a relay leg that keeps ACKing.
struct PatrolWatch {
    who: PatrolCandidate,
    /// Readings taken at the last round that saw this sender move.
    activity_seen: u64,
    peer_packets_seen: u64,
    /// Consecutive rounds each reading has stayed put.
    app_silent_rounds: u32,
    peer_silent_rounds: u32,
}

impl PatrolWatch {
    /// A sender seen for the first time. This round establishes its
    /// baselines and has observed no interval yet, so it holds nothing
    /// against it.
    const fn new(who: PatrolCandidate, activity: u64, packets: u64) -> Self {
        Self {
            who,
            activity_seen: activity,
            peer_packets_seen: packets,
            app_silent_rounds: 0,
            peer_silent_rounds: 0,
        }
    }

    /// Folds this round's readings: a counter that moved rebaselines and
    /// resets its own silence run.
    fn observe(&mut self, activity: u64, packets: u64) {
        if activity == self.activity_seen {
            self.app_silent_rounds = self.app_silent_rounds.saturating_add(1);
        } else {
            self.activity_seen = activity;
            self.app_silent_rounds = 0;
        }
        if packets == self.peer_packets_seen {
            self.peer_silent_rounds = self.peer_silent_rounds.saturating_add(1);
        } else {
            self.peer_packets_seen = packets;
            self.peer_silent_rounds = 0;
        }
    }

    /// Consecutive rounds silent at BOTH levels, the only run allowed to
    /// convict.
    fn silent_rounds(&self) -> u32 {
        self.app_silent_rounds.min(self.peer_silent_rounds)
    }
}

/// What one patrol round found, over one address family.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct PatrolRound {
    evicted: Evictions,
    /// Senders past [`PATROL_STALE_ROUNDS`] of application silence that the
    /// round left in place. A gauge reading, not an accumulation.
    stale: u64,
}

/// How many downlink senders one eviction pass took the route away from,
/// split by what proved them dead. Returned rather than counted in place so
/// the process-wide series is fed once by the task that drove the pass, and
/// so the verdict split is observable in a unit test without a global.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Evictions {
    closed: u64,
    silent: u64,
}

impl Evictions {
    /// Records one eviction under the reason that justified it.
    fn note(&mut self, reason: EvictReason) {
        match reason {
            EvictReason::Closed => self.closed += 1,
            EvictReason::Silent => self.silent += 1,
        }
    }

    /// Adds another pass's verdicts (a second address family, a later
    /// round) to this one.
    fn merge(&mut self, other: Self) {
        self.closed += other.closed;
        self.silent += other.silent;
    }

    /// Evictions under every reason.
    const fn total(self) -> u64 {
        self.closed + self.silent
    }

    /// Publishes the pass into the node's route series.
    fn publish(self) {
        let m = crate::metrics::route_metrics();
        m.add_evicted(EvictReason::Closed, self.closed);
        m.add_evicted(EvictReason::Silent, self.silent);
    }
}

/// Address-generic route table shared by the IPv4 and IPv6 maps.
struct RouteTable<A: std::hash::Hash + Eq + Copy>(Mutex<HashMap<A, RouteSlot<A>>>);

impl<A: std::hash::Hash + Eq + Copy> Default for RouteTable<A> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<A: std::hash::Hash + Eq + Copy> RouteTable<A> {
    /// Adds `tx` to the slot for `ip`, creating the slot when absent.
    /// A channel already present (same sender) is not duplicated. At
    /// capacity one channel is sacrificed: a channel whose connection has
    /// closed if there is one, else the OLDEST, which on a sticky takeover
    /// is the stale generation's, so the semantics degrade to the historical
    /// replace-on-reconnect behavior.
    ///
    /// Preferring a closed one matters precisely when the cap is reached for
    /// the wrong reason. A slot that filled up with dead senders makes the
    /// one channel still serving the oldest, and oldest-first would then
    /// take down the only live owner on the next registration. The scan
    /// reads a QUIC connection under the map guard, which is why it is
    /// reached only at the cap and never on the common path.
    ///
    /// The sacrificed channel's connection is closed. An identity's
    /// connections all share its address, so this cap is the per-identity
    /// connection cap, and it only bounds anything if the connection that
    /// lost its downlink stops holding the exit too.
    fn register(&self, ip: A, tx: tokio::sync::mpsc::Sender<Vec<u8>>) {
        let evicted = {
            let mut routes = self.0.lock();
            let slot = routes
                .entry(ip)
                .or_insert_with(|| RouteSlot::new(tx.clone()));
            if slot.senders.iter().any(|s| s.tx.same_channel(&tx)) {
                return;
            }
            let evicted = if slot.senders.len() >= MAX_SENDERS_PER_IP {
                let victim = slot
                    .senders
                    .iter()
                    .position(|d| d.peer.as_ref().is_some_and(|p| p.is_closed()))
                    .unwrap_or(0);
                slot.senders.remove(victim).peer
            } else {
                None
            };
            slot.senders.push(Downlink {
                tx,
                activity: None,
                peer: None,
                stale: Arc::new(AtomicBool::new(false)),
                replaced: Arc::new(AtomicBool::new(false)),
            });
            tracing::debug!(
                senders = slot.senders.len(),
                "multihop: bonded downlink route registered"
            );
            evicted
        };
        if let Some(peer) = evicted
            && !peer.is_closed()
        {
            peer.close();
        }
    }

    /// Attaches the liveness handles to `tx`'s route entry under `ip`, so a
    /// later takeover re-check can judge that connection. No-op if the slot
    /// or the channel is already gone.
    fn attach_liveness(
        &self,
        ip: A,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        activity: Arc<AtomicU64>,
        peer: Option<Arc<dyn PeerLiveness>>,
    ) {
        let mut routes = self.0.lock();
        if let Some(slot) = routes.get_mut(&ip)
            && let Some(d) = slot.senders.iter_mut().find(|d| d.tx.same_channel(tx))
        {
            d.activity = Some(activity);
            d.peer = peer;
        }
    }

    /// Snapshots the OTHER liveness-tracked channels sharing `ip` with
    /// `newcomer` (i.e. the predecessors a sticky-IP takeover just landed
    /// on top of), each paired with its current inbound-activity reading.
    /// A later [`Self::evict_stale_predecessors`] compares against these to
    /// drop only the ones whose peer stayed silent. Empty when `newcomer`
    /// is the sole owner (no takeover). Channels with no liveness handle
    /// are excluded: their liveness is unknown, so they are never evicted.
    fn snapshot_predecessors(
        &self,
        ip: A,
        newcomer: &tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Vec<PredecessorSnapshot> {
        let routes = self.0.lock();
        let Some(slot) = routes.get(&ip) else {
            return Vec::new();
        };
        slot.senders
            .iter()
            .filter(|d| !d.tx.same_channel(newcomer))
            .filter_map(|d| {
                d.activity.as_ref().map(|a| PredecessorSnapshot {
                    tx: d.tx.clone(),
                    activity: a.clone(),
                    activity_seen: a.load(Ordering::Relaxed),
                    peer: d.peer.clone(),
                    peer_packets_seen: d.peer.as_ref().map_or(0, |p| p.packets_from_peer()),
                    replaced: d.replaced.clone(),
                })
            })
            .collect()
    }

    /// One look at the predecessors of a sticky-IP takeover. A predecessor
    /// whose connection has closed is dropped immediately; one that has gone
    /// silent at BOTH the application and the QUIC level is dropped once
    /// `convict_on_silence` says the window is over. Dropping it removes its
    /// channel and its learned flows, so the re-used flows re-pin to a live
    /// sender on the next downlink packet instead of black-holing until the
    /// QUIC idle timeout.
    ///
    /// Application silence alone is NOT a death certificate: a live client
    /// with nothing to send goes quiet for seconds at a time, and convicting
    /// it took its flows away and black-holed it permanently (2026-08-02).
    /// Survivors stay in `snapshot` for the next look; the convicted are
    /// removed, so a repeated call never double-counts. Returns the
    /// verdicts, split by what proved each victim dead.
    fn evict_stale_predecessors(
        &self,
        ip: A,
        snapshot: &mut Vec<PredecessorSnapshot>,
        convict_on_silence: bool,
    ) -> Evictions {
        let mut evicted = Evictions::default();
        let mut newly_replaced = false;
        snapshot.retain(|p| {
            let closed = p.peer.as_ref().is_some_and(|c| c.is_closed());
            let app_silent = p.activity.load(Ordering::Relaxed) == p.activity_seen;
            let peer_silent = p
                .peer
                .as_ref()
                .is_none_or(|c| c.packets_from_peer() == p.peer_packets_seen);
            let reason = if closed {
                Some(EvictReason::Closed)
            } else if convict_on_silence && app_silent && peer_silent {
                Some(EvictReason::Silent)
            } else {
                None
            };
            if let Some(reason) = reason {
                self.unregister_if_owner(ip, &p.tx);
                evicted.note(reason);
            } else {
                // Silent since the newcomer came, at both levels: out of the
                // share of new flows until it is heard again. A live old
                // session in a make-before-break swap still ACKs what it
                // reads until its close, so it is never replaced before it.
                let replaced = app_silent && peer_silent;
                if replaced && !p.replaced.swap(true, Ordering::Relaxed) {
                    newly_replaced = true;
                } else if !replaced {
                    p.replaced.store(false, Ordering::Relaxed);
                }
            }
            reason.is_none()
        });
        if newly_replaced && let Some(slot) = self.0.lock().get(&ip) {
            slot.relearn.fetch_add(1, Ordering::Relaxed);
        }
        evicted
    }

    /// The relearn generation of `ip`'s slot (see [`RouteSlot::relearn`]),
    /// or a generation of its own that never moves when `ip` has no slot.
    fn relearn_generation(&self, ip: A) -> Arc<AtomicU64> {
        self.0
            .lock()
            .get(&ip)
            .map_or_else(|| Arc::new(AtomicU64::new(0)), |slot| slot.relearn.clone())
    }

    /// One round of the permanent patrol (see [`patrol_stale_downlinks`])
    /// over the slots holding MORE THAN ONE sender: only a shared slot can
    /// black-hole a flow, because only there does a dead sender hold a share
    /// of the 5-tuple hash that a live one would otherwise have served.
    ///
    /// `state` carries the per-sender baselines between rounds and is
    /// rebuilt each time, so a sender that left, and a slot that fell back
    /// to a single owner, drop out of it.
    ///
    /// Lock discipline: the map guard is taken once, only to clone handles,
    /// and released before any QUIC connection is read or any route removed.
    /// [`Self::unregister_if_owner`] takes that same non-reentrant guard.
    fn patrol_round(&self, state: &mut HashMap<A, Vec<PatrolWatch>>) -> PatrolRound {
        let candidates: Vec<(A, Vec<PatrolCandidate>)> = {
            let routes = self.0.lock();
            routes
                .iter()
                .filter(|(_, slot)| slot.senders.len() > 1)
                .map(|(ip, slot)| {
                    let watched = slot
                        .senders
                        .iter()
                        .filter_map(|d| {
                            // A sender with no liveness handles cannot be
                            // judged, so it is never a victim: the window
                            // between `register` and `attach_liveness`, and
                            // the plain channels the unit tests register.
                            Some(PatrolCandidate {
                                tx: d.tx.clone(),
                                activity: d.activity.clone()?,
                                peer: d.peer.clone()?,
                                stale: d.stale.clone(),
                            })
                        })
                        .collect();
                    (*ip, watched)
                })
                .collect()
        };

        let mut round = PatrolRound::default();
        let mut next: HashMap<A, Vec<PatrolWatch>> = HashMap::with_capacity(candidates.len());
        for (ip, watched) in candidates {
            let mut carried = state.remove(&ip).unwrap_or_default();
            let mut kept = Vec::with_capacity(watched.len());
            for who in watched {
                let activity = who.activity.load(Ordering::Relaxed);
                let packets = who.peer.packets_from_peer();
                let closed = who.peer.is_closed();
                let previous = carried.iter().position(|w| w.who.tx.same_channel(&who.tx));
                let watch = match previous {
                    Some(i) => {
                        let mut w = carried.swap_remove(i);
                        w.observe(activity, packets);
                        w
                    }
                    None => PatrolWatch::new(who, activity, packets),
                };
                let reason = if closed {
                    Some(EvictReason::Closed)
                } else if watch.silent_rounds() >= PATROL_SILENT_ROUNDS {
                    Some(EvictReason::Silent)
                } else {
                    None
                };
                match reason {
                    Some(reason) => {
                        self.unregister_if_owner(ip, &watch.who.tx);
                        round.evicted.note(reason);
                    }
                    None => {
                        // Publishing the verdict is what takes the sender out
                        // of the downlink hash. Counting it and leaving it in
                        // the fan-out is what black-holed a share of every
                        // reconnecting client's flows (2026-08-24).
                        let stale = watch.app_silent_rounds >= PATROL_STALE_ROUNDS;
                        watch.who.stale.store(stale, Ordering::Relaxed);
                        if stale {
                            round.stale += 1;
                        }
                        kept.push(watch);
                    }
                }
            }
            if !kept.is_empty() {
                next.insert(ip, kept);
            }
        }
        *state = next;
        round
    }

    /// Removes ONLY `owner`'s channel from `ip`'s slot (and the slot
    /// itself once empty). A dying connection must not tear down the
    /// channels of its bonded siblings, nor of a same-pubkey successor
    /// that took the address over.
    fn unregister_if_owner(&self, ip: A, owner: &tokio::sync::mpsc::Sender<Vec<u8>>) {
        let mut routes = self.0.lock();
        if let Some(slot) = routes.get_mut(&ip) {
            slot.senders.retain(|s| !s.tx.same_channel(owner));
            // Drop any learned flow pointing at the departed channel so a
            // stale owner can never be re-selected on the downlink.
            slot.flows.retain(|_, s| !s.same_channel(owner));
            if slot.senders.is_empty() {
                routes.remove(&ip);
            }
        }
    }

    /// Learns (from an uplink packet) that `key`'s flow is owned by
    /// `owner` under `ip`. No-op if the slot is gone (connection closed).
    fn note_flow(&self, ip: A, key: u64, owner: &tokio::sync::mpsc::Sender<Vec<u8>>) {
        let mut routes = self.0.lock();
        if let Some(slot) = routes.get_mut(&ip) {
            slot.note_flow(key, owner);
        }
    }

    /// Snapshot of the addresses with at least one live downlink route.
    /// These are the tunnel IPs that currently hold a multi-hop session;
    /// the NAT-PMP orphan reaper diffs them against the allocator's active
    /// internal IPs to find departed clients.
    fn snapshot_keys(&self) -> Vec<A> {
        self.0.lock().keys().copied().collect()
    }

    /// Picks the channel for `pkt` and try-sends. Selection order: the
    /// flow's learned owner (recorded from the uplink, so a session only
    /// ever gets its own return traffic even when several sessions share
    /// one sticky IP), else the 5-tuple hash (per-flow ordering for a
    /// single bonded client), else round-robin. A `Closed` channel is
    /// pruned in place and the packet is retried on the survivors; a
    /// `Full` channel drops the packet (TCP retransmits).
    fn dispatch(&self, ip: A, pkt: &[u8]) {
        let flow_key = canonical_flow_key(pkt);
        loop {
            let tx = {
                let routes = self.0.lock();
                let Some(slot) = routes.get(&ip) else {
                    crate::metrics::downlink_metrics().inc_no_route();
                    return;
                };
                let n = slot.senders.len();
                if n == 0 {
                    crate::metrics::downlink_metrics().inc_no_route();
                    return;
                }
                // Senders the patrol reported stale stay registered but
                // must serve nothing: their channel is open, so a packet
                // handed to one is swallowed with no `Closed` to trigger a
                // re-route. Falling back to the whole fan-out when every
                // sender is stale keeps a quiet client routable rather than
                // turning it into `no_route` drops.
                let serving = slot.senders.iter().filter(|d| !d.is_stale()).count();
                let use_all = serving == 0;
                // A new flow goes to a sender no newcomer replaced, while
                // there is one: a replaced sender has been silent since its
                // successor took the address, so its client is gone or no
                // longer reads it.
                let fresh = slot
                    .senders
                    .iter()
                    .filter(|d| !d.is_stale() && !d.is_replaced())
                    .count();
                let skip_replaced = !use_all && fresh > 0;
                let pool = if use_all {
                    n
                } else if skip_replaced {
                    fresh
                } else {
                    serving
                };
                // Prefer the flow's learned owner, but only while it is
                // still a serving sender under this IP; otherwise fall back
                // to the hash so a departed or stale owner never
                // black-holes the flow.
                let owned = flow_key
                    .and_then(|k| slot.flows.get(&k))
                    .filter(|owner| {
                        slot.senders
                            .iter()
                            .any(|s| s.tx.same_channel(owner) && (use_all || !s.is_stale()))
                    })
                    .cloned();
                match owned {
                    Some(owner) => owner,
                    None => {
                        let idx = match warrenguard_transport_core::flow_hash_5tuple(pkt) {
                            Some(h) => (h as usize) % pool,
                            None => {
                                slot.rr.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % pool
                            }
                        };
                        match slot
                            .senders
                            .iter()
                            .filter(|d| {
                                use_all || !(d.is_stale() || (skip_replaced && d.is_replaced()))
                            })
                            .nth(idx)
                        {
                            Some(d) => d.tx.clone(),
                            // Unreachable: `idx < pool`, which is the length
                            // of the sequence just filtered. Serving the whole
                            // fan-out keeps a selection bug from becoming the
                            // black hole this code exists to prevent.
                            None => slot.senders[idx % n].tx.clone(),
                        }
                    }
                }
            };
            match tx.try_send(pkt.to_vec()) {
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    self.unregister_if_owner(ip, &tx);
                    // Retry on the remaining channels (the loop exits via
                    // the `return` above once the slot is empty).
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    // Drop (TCP retransmits), but keep the loss visible: a
                    // sustained Full means this connection's tx task is not
                    // draining and every flow pinned to it stalls silently.
                    crate::metrics::downlink_metrics().inc_channel_full();
                    static FULL_DROPS: std::sync::atomic::AtomicU64 =
                        std::sync::atomic::AtomicU64::new(0);
                    let n = FULL_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n.is_multiple_of(5_000) {
                        tracing::warn!(
                            total_drops = n + 1,
                            "multihop: downlink channel full, dropping (rate-limited log)"
                        );
                    }
                    return;
                }
                Ok(()) => return,
            }
        }
    }
}

/// Routes exit-TUN downlink packets to the owning multi-hop connection
/// by inner destination IPv4.
///
/// Replaces the broken model where every connection's TX task competed
/// on a shared `tun.recv()`: the kernel hands each TUN packet to exactly
/// one reader, so with more than one connection a downlink packet went
/// to a random TX task and was sealed for the wrong client's HPKE
/// session - only the first connection ever worked. A single reader
/// task ([`pump_multihop_tun_router`]) instead parses each packet's
/// destination IPv4 and forwards it to that connection's bounded
/// channel; the per-connection TX task then seals and sends as before.
#[derive(Default)]
pub(crate) struct MultihopTunRouter {
    routes: RouteTable<Ipv4Addr>,
    /// Multi-hop `/v2` dual-stack: per-connection downlink channels keyed
    /// on the assigned IPv6. Same one-reader-fans-out model as `routes`;
    /// a single TUN reader dispatches each downlink packet to the owning
    /// connection(s) by destination address, IPv4 or IPv6.
    routes_v6: RouteTable<Ipv6Addr>,
}

impl MultihopTunRouter {
    /// Registers a downlink channel for `ip` (bonded connections of the
    /// same client stack up under one slot; see [`RouteTable::register`]).
    fn register(&self, ip: Ipv4Addr, tx: tokio::sync::mpsc::Sender<Vec<u8>>) {
        self.routes.register(ip, tx);
    }

    /// Removes the downlink route for `ip` ONLY where it points at
    /// `owner`'s channel. See [`RouteTable::unregister_if_owner`].
    fn unregister_if_owner(&self, ip: Ipv4Addr, owner: &tokio::sync::mpsc::Sender<Vec<u8>>) {
        self.routes.unregister_if_owner(ip, owner);
    }

    /// Tunnel IPv4s that currently hold a live downlink route (i.e. an
    /// active multi-hop session). Source of truth for the NAT-PMP orphan
    /// reaper in multi-hop mode.
    fn active_ipv4s(&self) -> std::collections::HashSet<Ipv4Addr> {
        self.routes.snapshot_keys().into_iter().collect()
    }

    /// `/v2` dual-stack mirror of [`Self::unregister_if_owner`].
    fn unregister_v6_if_owner(&self, ip: Ipv6Addr, owner: &tokio::sync::mpsc::Sender<Vec<u8>>) {
        self.routes_v6.unregister_if_owner(ip, owner);
    }

    /// `/v2` dual-stack: register a downlink channel for an assigned
    /// IPv6 (same stacking semantics as [`Self::register`]).
    fn register_v6(&self, ip: Ipv6Addr, tx: tokio::sync::mpsc::Sender<Vec<u8>>) {
        self.routes_v6.register(ip, tx);
    }

    /// Attach a connection's liveness handles to its downlink route(s)
    /// (see [`RouteTable::attach_liveness`]).
    fn attach_liveness(
        &self,
        ip: Ipv4Addr,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        activity: Arc<AtomicU64>,
        peer: Option<Arc<dyn PeerLiveness>>,
    ) {
        self.routes.attach_liveness(ip, tx, activity, peer);
    }

    /// `/v2` dual-stack mirror of [`Self::attach_liveness`].
    fn attach_liveness_v6(
        &self,
        ip: Ipv6Addr,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        activity: Arc<AtomicU64>,
        peer: Option<Arc<dyn PeerLiveness>>,
    ) {
        self.routes_v6.attach_liveness(ip, tx, activity, peer);
    }

    /// Snapshot the predecessors a sticky-IP takeover landed on (see
    /// [`RouteTable::snapshot_predecessors`]).
    fn snapshot_predecessors(
        &self,
        ip: Ipv4Addr,
        newcomer: &tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Vec<PredecessorSnapshot> {
        self.routes.snapshot_predecessors(ip, newcomer)
    }

    /// `/v2` dual-stack mirror of [`Self::snapshot_predecessors`].
    fn snapshot_predecessors_v6(
        &self,
        ip: Ipv6Addr,
        newcomer: &tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Vec<PredecessorSnapshot> {
        self.routes_v6.snapshot_predecessors(ip, newcomer)
    }

    /// Evict the predecessors proven dead (see
    /// [`RouteTable::evict_stale_predecessors`]).
    fn evict_stale_predecessors(
        &self,
        ip: Ipv4Addr,
        snapshot: &mut Vec<PredecessorSnapshot>,
        convict_on_silence: bool,
    ) -> Evictions {
        self.routes
            .evict_stale_predecessors(ip, snapshot, convict_on_silence)
    }

    /// `/v2` dual-stack mirror of [`Self::evict_stale_predecessors`].
    fn evict_stale_predecessors_v6(
        &self,
        ip: Ipv6Addr,
        snapshot: &mut Vec<PredecessorSnapshot>,
        convict_on_silence: bool,
    ) -> Evictions {
        self.routes_v6
            .evict_stale_predecessors(ip, snapshot, convict_on_silence)
    }

    /// The relearn generation of `ip`'s downlink slot, which a connection's
    /// [`FlowNoter`] follows.
    fn relearn_generation(&self, ip: Ipv4Addr) -> Arc<AtomicU64> {
        self.routes.relearn_generation(ip)
    }

    /// Routes one inner packet to a connection owning its destination
    /// address. Handles both IPv4 and IPv6 inner packets (multi-hop
    /// `/v2` dual-stack). Drops silently when there is no route, the
    /// packet is neither v4 nor v6, or the channel is full (TCP
    /// retransmits); prunes channels whose receiver is gone.
    fn dispatch(&self, pkt: &[u8]) {
        match pkt.first().map(|b| b >> 4) {
            Some(6) => match dst_ipv6(pkt) {
                Some(dst) => self.routes_v6.dispatch(dst, pkt),
                None => crate::metrics::downlink_metrics().inc_unroutable(),
            },
            _ => match dst_ipv4(pkt) {
                Some(dst) => self.routes.dispatch(dst, pkt),
                None => crate::metrics::downlink_metrics().inc_unroutable(),
            },
        }
    }

    /// Learn, from an uplink packet, which bonded connection (`owner`) owns
    /// its flow, keyed on the client's own source IP (the slot the downlink
    /// reply targets). MUST be called only AFTER the anti-spoof gate has
    /// proven the source IP is this connection's allocation, so one client
    /// can never plant a flow owner under another client's IP.
    fn note_uplink(&self, pkt: &[u8], owner: &tokio::sync::mpsc::Sender<Vec<u8>>) {
        let Some(key) = canonical_flow_key(pkt) else {
            return;
        };
        match pkt.first().map(|b| b >> 4) {
            Some(6) => {
                if let Some(src) = src_ipv6(pkt) {
                    self.routes_v6.note_flow(src, key, owner);
                }
            }
            _ => {
                if let Some(src) = src_ipv4(pkt) {
                    self.routes.note_flow(src, key, owner);
                }
            }
        }
    }
}

/// Extracts the destination IPv6 from a raw inner IP packet, or `None`
/// when the packet is too short or not IPv6. The IPv6 header is fixed at
/// 40 bytes with the destination address in the last 16 (offset 24..40).
fn dst_ipv6(pkt: &[u8]) -> Option<Ipv6Addr> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&pkt[24..40]);
    Some(Ipv6Addr::from(octets))
}

/// Extracts the source IPv6 from a raw inner IP packet (offset 8..24), or
/// `None` when too short or not IPv6.
fn src_ipv6(pkt: &[u8]) -> Option<Ipv6Addr> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&pkt[8..24]);
    Some(Ipv6Addr::from(octets))
}

/// Single TUN reader: forwards each downlink packet to the owning
/// connection's channel via [`MultihopTunRouter::dispatch`].
///
/// MUST survive transient TUN read errors (EINTR/ENOBUFS bursts under
/// high PPS): this task is the downlink for EVERY client of the exit,
/// and the 2026-06-11 incident showed that exiting on the first error
/// blackholes all connected users silently (QUIC stays alive, so
/// clients keep a dead "Connected" until the service is restarted).
/// Only a long unbroken error streak (TUN truly gone) ends the task.
async fn pump_multihop_tun_router<T: PacketDevice>(tun: T, router: Arc<MultihopTunRouter>) {
    const MAX_CONSECUTIVE_TUN_ERRORS: u32 = 10_000;
    let mut consecutive_errors: u32 = 0;
    loop {
        match tun.recv().await {
            Ok(pkt) => {
                consecutive_errors = 0;
                router.dispatch(&pkt);
            }
            Err(e) => {
                consecutive_errors += 1;
                if consecutive_errors == 1 || consecutive_errors.is_multiple_of(1_000) {
                    tracing::warn!(
                        error = %e,
                        consecutive_errors,
                        "multihop TUN reader: transient read error, retrying"
                    );
                }
                if consecutive_errors >= MAX_CONSECUTIVE_TUN_ERRORS {
                    tracing::error!(
                        "multihop TUN reader: TUN permanently unreadable, downlink stops                          (exit needs a restart)"
                    );
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
    }
}

/// Permanent low-frequency patrol over the shared downlink slots, one task
/// per router.
///
/// Every other janitor on this table is one-shot. A serve task unregisters
/// its own channel when it ends, [`RouteTable::dispatch`] prunes a channel
/// whose receiver is gone, and the sticky-IP takeover re-check watches its
/// predecessors for one client idle timeout and stops. A sender whose serve-task teardown raced
/// or died, and a closed channel in a slot no downlink traffic reaches, are
/// looked at by none of them ever again. In production one exit slot carried
/// seven dead senders out of fifteen for tens of minutes: each kept its
/// share of the 5-tuple hash, and since a learned flow is first-writer-wins,
/// a re-established flow that landed on one black-holed completely.
///
/// What this deliberately CANNOT do: convict a sender whose client vanished
/// while its relay leg stays up. On a multi-hop session the exit's QUIC peer
/// is the RELAY, so `packets_from_peer` counts the relay's ACKs of the
/// exit's own downlink sends and never freezes. Convicting on application
/// silence alone is what black-holed live sessions on 2026-08-02, so the
/// patrol refuses to; those senders are counted instead
/// (`RouteSnapshot::stale_senders`) and bounding their lifetime belongs to
/// the client chain, which closes a connection whose own peer stopped
/// answering.
///
/// Why running the takeover re-check's verdict continuously is not a wider
/// risk than running it once after a collision: it is applied to the same
/// population (only slots with more than one sender, the only ones where a
/// dead sender takes a share of the 5-tuple hash away from a live one) and
/// it demands the same evidence, a silence as long as a live client's idle
/// timeout.
///
/// Cost: one short map lock per address family per round, and nothing at all
/// on the per-packet path.
async fn patrol_stale_downlinks(router: Arc<MultihopTunRouter>) {
    let mut v4: HashMap<Ipv4Addr, Vec<PatrolWatch>> = HashMap::new();
    let mut v6: HashMap<Ipv6Addr, Vec<PatrolWatch>> = HashMap::new();
    loop {
        tokio::time::sleep(PATROL_INTERVAL).await;
        let mut round = router.routes.patrol_round(&mut v4);
        let round_v6 = router.routes_v6.patrol_round(&mut v6);
        round.evicted.merge(round_v6.evicted);
        round.stale += round_v6.stale;
        crate::metrics::route_metrics().set_stale_senders(round.stale);
        if round.evicted.total() > 0 {
            round.evicted.publish();
            // At most one line per round, and a round can only evict senders
            // registered since the previous one, so this cannot run away.
            // Counts only: every address in this table is a client's.
            tracing::info!(
                closed = round.evicted.closed,
                silent = round.evicted.silent,
                stale = round.stale,
                "multihop: patrol evicted dead downlink sender(s) from shared slot(s)"
            );
        }
    }
}

/// Multi-hop termination with TUN bridge.
///
/// Variant of [`serve_multihop_echo`] that forwards opened plaintext
/// IP packets onto a local TUN device instead of echoing them back.
/// Each accepted connection drives a bidirectional pump:
///
/// - **RX (client -> exit -> TUN)**: `Quinn::read_datagram` -> `decode_frame`
///   -> [`SessionCache`] lookup -> [`ExitSession::open`] -> `tun.send`.
/// - **TX (TUN -> exit -> client)**: a single TUN reader
///   ([`pump_multihop_tun_router`]) routes each packet to the owning
///   connection by destination IPv4, which then seals it with its
///   latest [`ExitSession::seal_response`] (a rekey replaces the sealing
///   context atomically) -> `encode_frame` -> `Quinn::send_datagram`.
///
/// A connection the exit cannot assign a tunnel address to is refused at
/// setup: the rx pump's inner-source anti-spoof gate compares against that
/// address and would have nothing to enforce without one.
///
/// The reverse-direction seq counter is connection-local and resets
/// to zero per connection. The client-side anti-replay window
/// observes the exit's counter via the per-epoch `ReplayWindow` slot
/// (cf. the client `multi_hop::MultiHopClient` doctrine overlap
/// state).
///
/// When `daita_config` is `Some(cfg)` and the config is enabled,
/// every accepted multi-hop connection builds a fresh
/// [`DaitaState`] from that config and runs a third "padding timer"
/// task alongside the standard rx + tx pumps. The timer drives the
/// maybenot framework over the per-conn [`DaitaState`] and emits
/// DAITA dummies on the reverse direction when the per-machine
/// action timer expires. A `None` or disabled config adds no task and no
/// overhead.
///
/// This entry point runs one FIXED config for every connection (each conn
/// still gets an independent [`DaitaState`] instance: separate maybenot
/// timers + RNG), which is what tests and pinned ops investigations need.
/// The production dispatcher instead arms a curated pool on the shared
/// ctx ([`ExitTerminateCtx::with_daita_pool`]) so every connection samples
/// its own machine. Either way, a `wants_daita` client is granted the spec
/// this connection actually runs, via `IpAssign.daita_spec`.
///
/// # Errors
///
/// - [`MultihopExitError::EndpointClosed`] when the underlying
///   `endpoint.accept()` returns `None`.
#[allow(clippy::too_many_arguments)]
pub async fn serve_multihop_with_tun_and_daita<T>(
    endpoint: Endpoint,
    exit_x25519_privkey: WarrenKemPrivateKey,
    exit_id: ExitId,
    tun: T,
    daita_config: Option<warrenguard_wire::DaitaConfig>,
    daita_machine_name: Option<String>,
    ip_allocator: Arc<Mutex<IpAllocator>>,
    ip_allocator_v6: Option<Arc<Mutex<IpAllocatorV6>>>,
) -> Result<(), MultihopExitError>
where
    T: PacketDevice + Clone,
{
    let ctx = ExitTerminateCtx::new(
        exit_x25519_privkey,
        exit_id,
        tun,
        daita_config,
        daita_machine_name,
        ip_allocator,
        ip_allocator_v6,
        // Standalone-listener entry point (tests, self-hosted single
        // tenant): no allowlist, every client admitted. The production
        // unified dispatcher passes a real allowlist via
        // `ExitTerminateCtx::new`.
        None,
    );
    serve_multihop_with_ctx(endpoint, ctx).await
}

/// Serve a standalone multi-hop exit with a terminate context the caller
/// built, for a single-tenant exit that attaches more than
/// [`serve_multihop_with_tun_and_daita`] takes, such as the post-quantum
/// seal ([`ExitTerminateCtx::with_xwing_secret`]).
///
/// # Errors
///
/// - [`MultihopExitError::EndpointClosed`] when the underlying
///   `endpoint.accept()` returns `None`.
pub async fn serve_multihop_with_ctx<T>(
    endpoint: Endpoint,
    ctx: ExitTerminateCtx<T>,
) -> Result<(), MultihopExitError>
where
    T: PacketDevice + Clone,
{
    while let Some(incoming) = endpoint.accept().await {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "multihop incoming handshake failed");
                    return;
                }
            };
            terminate_connection(conn, SetupSource::AcceptFromConn, ctx).await;
        });
    }
    Err(MultihopExitError::EndpointClosed)
}

/// Per-connection datapath counters for node telemetry (doc 52 §4.2),
/// read from `quinn::Connection::stats()` in production. The byte and
/// packet fields are cumulative for the connection's lifetime; `rtt_us`
/// is the current smoothed RTT. Node-level aggregation (summing across
/// connections, never surfacing a per-client identifier, invariant I2)
/// happens in the exit telemetry sampler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnDatapathStats {
    /// Bytes sent on the wire (all QUIC traffic over UDP), cumulative.
    pub bytes_tx: u64,
    /// Bytes received on the wire, cumulative.
    pub bytes_rx: u64,
    /// UDP datagrams sent, cumulative.
    pub datagrams_tx: u64,
    /// UDP datagrams received, cumulative.
    pub datagrams_rx: u64,
    /// Packets QUIC declared lost, cumulative.
    pub lost_packets: u64,
    /// Congestion events, cumulative.
    pub congestion_events: u64,
    /// Current smoothed RTT in microseconds (a gauge, not cumulative).
    pub rtt_us: u32,
}

/// A connection that can be force-closed on revocation. Implemented for
/// the real `quinn::Connection` in production; the test suite supplies a
/// fake that records closes, so the registry's bookkeeping can be tested
/// without a live QUIC handshake. `pub` only because it appears as a
/// bound on [`MultihopSessionRegistry`]; not part of the intended API.
pub trait ClosableConn: Send + Sync + 'static {
    /// Close the connection with the opaque multi-hop policy-rejection
    /// code (the same one every setup-time rejection uses, so a relay
    /// observing the close learns nothing about the client's status).
    fn close_rejected(&self);

    /// Close the connection with the operational lease-expired code, which
    /// the client treats as a loss and redials after (never a rejection).
    fn close_lease_expired(&self);

    /// Live datapath counters for node telemetry, or `None` for a
    /// connection type that does not track them (test fakes). Default
    /// `None` so existing impls compile unchanged.
    fn datapath_stats(&self) -> Option<ConnDatapathStats> {
        None
    }

    /// The immediate QUIC peer's outer socket address (5-tuple source), or
    /// `None` for a connection type that does not expose one (test fakes).
    /// Feeds the Port Fail defense-in-depth guard's connected-real-IP set via
    /// [`MultihopSessionRegistry::snapshot_ipv4_sources_excluding`]. Default
    /// `None` so existing impls compile unchanged.
    fn remote_address(&self) -> Option<std::net::SocketAddr> {
        None
    }
}

impl ClosableConn for Connection {
    fn close_rejected(&self) {
        self.close(quinn::VarInt::from_u32(WARREN_MH_REJECTED), &[]);
    }

    fn close_lease_expired(&self) {
        self.close(quinn::VarInt::from_u32(WARREN_MH_LEASE_EXPIRED), &[]);
    }

    fn remote_address(&self) -> Option<std::net::SocketAddr> {
        // Inherent `quinn::Connection::remote_address` (not this trait method).
        Some(quinn::Connection::remote_address(self))
    }

    fn datapath_stats(&self) -> Option<ConnDatapathStats> {
        let s = self.stats();
        Some(ConnDatapathStats {
            bytes_tx: s.udp_tx.bytes,
            bytes_rx: s.udp_rx.bytes,
            datagrams_tx: s.udp_tx.datagrams,
            datagrams_rx: s.udp_rx.datagrams,
            lost_packets: s.path.lost_packets,
            congestion_events: s.path.congestion_events,
            rtt_us: u32::try_from(s.path.rtt.as_micros()).unwrap_or(u32::MAX),
        })
    }
}

/// Worst case before a deployer's orphan reaper frees the NAT-PMP lease a
/// departed client left behind (a 30 s grace polled every 10 s in the
/// reference deployment). The port's post-release cooldown starts there, not
/// at the departure, which is why the retention below has to cover both.
const ORPHAN_LEASE_RECLAIM_WORST_CASE_SECS: u64 = 40;

/// How long a departed client's tunnel-IP attribution is retained past its last
/// connection.
///
/// It bounds two things. The admin port-forward view, where the lingering
/// lease must stay attributed to its real owner instead of flipping to
/// `unknown` for the window right after an exit change. And, since
/// [`MultihopSessionRegistry::addresses_sharing_owner`] is what tells the
/// NAT-PMP allocator which addresses answer for one payer, the window in which
/// a payer that reconnects onto a new inner address can take its own pinned
/// port back.
///
/// The second one is the binding constraint, and it is far longer than the
/// first: the reaper's release arms a `NATPMP_PORT_COOLDOWN_SECS` cooldown on
/// the port, and only this grouping lifts it, so a retention that expires
/// first leaves the payer refused for the rest of the cooldown. Bounded, so
/// client churn cannot grow the map without end.
const DEPARTED_ATTRIBUTION_RETENTION: Duration = Duration::from_secs(360);

// The reclaim window this grouping now gates must outlast what it has to lift.
// Shortening the retention for the admin view alone would silently reintroduce
// the reconnect refusal, with nothing to say so.
const _: () = assert!(
    DEPARTED_ATTRIBUTION_RETENTION.as_secs()
        > ORPHAN_LEASE_RECLAIM_WORST_CASE_SECS + warrenguard_config::NATPMP_PORT_COOLDOWN_SECS
);

/// Cadence of the local allowlist-expiry sweep
/// ([`MultihopSessionRegistry::terminate_where`] driven by
/// [`ExitTerminateCtx::with_session_registry`]).
///
/// The per-entry `expires_at` was only ever consulted at ADMISSION, so a session
/// admitted a second before its subscription lapsed kept tunnelling until the
/// control plane told the exit to tear it down. During a control-plane outage
/// that never happens, and the egress window is then bounded by the client
/// rather than by the subscription. This sweep re-derives the same decision
/// locally, from state the exit already holds, so expiry no longer depends on a
/// poll landing. One interval is the worst-case overrun past `expires_at`; it is
/// deliberately short enough to matter and long enough not to walk the live set
/// pointlessly (a session is only ever closed once).
const SESSION_EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(10);

/// Arm the local allowlist-expiry sweep: every
/// [`SESSION_EXPIRY_SWEEP_INTERVAL`], force-close the live sessions whose
/// pubkey [`AllowlistHandle::is_allowed_at`] no longer admits.
///
/// It goes through [`AllowlistHandle`] for both halves of the verdict the exit
/// can decide on its own: the per-entry `expires_at` and the CRL. A deployer's control-plane refresh loop keeps that handle current, and this
/// sweep is what makes the teardown follow a lapsing subscription even while
/// that loop cannot reach the API - the case the control-plane broadcast alone
/// cannot cover. Counts only reach the log; a pubkey never does.
///
/// Generic over the connection type purely so the cadence is testable with the
/// registry's fake (`ExitTerminateCtx` itself only ever holds the real
/// `quinn::Connection`).
fn spawn_allowlist_expiry_sweep<C: ClosableConn>(
    registry: Arc<MultihopSessionRegistry<C>>,
    allowlist: AllowlistHandle,
) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SESSION_EXPIRY_SWEEP_INTERVAL).await;
            let closed = registry
                .terminate_where(|pk| allowlist.is_allowed_at(pk, warrenguard_config::unix_now()));
            if closed > 0 {
                tracing::info!(
                    closed,
                    "closed sessions whose local allowlist entry no longer admits them \
                     (expired subscription or revocation, decided without a \
                     control-plane poll)"
                );
            }
        }
    });
}

/// One tunnel-IP attribution entry for the admin port-forward view.
struct Ipv4Owner {
    pubkey: WarrenPubkey,
    /// `None` while the client has a live session. `Some(deadline)` once its
    /// last connection has left: the entry stays resolvable until `deadline`
    /// (see [`DEPARTED_ATTRIBUTION_RETENTION`]) so the orphan lease it leaves
    /// behind keeps its real owner until the reaper sweeps it.
    departed_deadline: Option<Instant>,
}

/// Registry of live multi-hop connections keyed by the admission identity.
///
/// Why this exists: the exit allowlist gate (`allowlist_admits`) runs
/// ONCE, at setup. Without this registry a pubkey that is de-allowlisted
/// or CRL-revoked mid-session keeps its tunnel until the client happens
/// to reconnect, an egress window bounded only by the client. The
/// refresh/CRL loops already broadcast the revoked pubkeys on the
/// `AllowlistHandle` revocation channel; this registry is what lets the
/// dispatcher act on that broadcast and force-close the in-flight
/// connection, bounding revocation latency to one poll interval.
///
/// A bonded client opens several QUIC connections under one pubkey, so a
/// wallet key maps to a set of `(conn_id, conn)`; a revocation closes them
/// all. Anonymous token serials occupy a separate key space and cannot be
/// evaluated against the wallet allowlist. Generic over [`ClosableConn`] (defaulting to the real
/// `quinn::Connection`) purely for unit-testability.
pub struct MultihopSessionRegistry<C: ClosableConn = Connection> {
    live: Mutex<HashMap<SessionKey, HashMap<ConnId, C>>>,
    /// Reverse map `assigned tunnel IPv4 -> owning account`, recorded at setup
    /// once the IP is allocated. Lets `port_forward_sync` attribute each NAT-PMP
    /// allocation (keyed by internal tunnel IP) to the owning subscriber in the
    /// admin view instead of showing `unknown`. A bonded client's connections
    /// share one sticky IP, so this holds one entry per client; a departed
    /// client's entry is tombstoned (not dropped) until its lease can no longer
    /// linger (see [`Ipv4Owner::departed_deadline`]).
    ipv4_to_pubkey: Mutex<HashMap<Ipv4Addr, Ipv4Owner>>,
    /// Told the serial of a token session whose last connection just ended,
    /// see [`Self::set_token_session_end_observer`].
    token_end_observer: std::sync::OnceLock<TokenSessionEndObserver>,
    /// Moves a token session's address ownership in the pool onto each
    /// serial its lease moves to; wired by
    /// [`ExitTerminateCtx::with_session_registry`].
    lease_owner_sink: std::sync::OnceLock<LeaseOwnerSink>,
    /// Held across a whole rebind, the pool move included: the anchor path
    /// and the lease refresh can rebind one session at the same time, and
    /// pool moves applied out of order would leave the pool on a serial the
    /// lease already left.
    lease_moves: Mutex<()>,
    /// Route admission state (control senders, anchors, retained locators),
    /// see the `route` submodule.
    route: route::RegistryRouteState,
    /// Wallet-signed sessions by tunnel address, see the `wallet` submodule.
    wallet: wallet::RegistryWalletState,
    /// Told each wallet session the gate admitted once its last connection
    /// ends, see [`Self::set_wallet_session_end_observer`].
    wallet_end_observer: std::sync::OnceLock<WalletSessionEndObserver>,
}

/// Callback a deployer wires with
/// [`MultihopSessionRegistry::set_wallet_session_end_observer`]. Same contract
/// as [`TokenSessionEndObserver`]: it runs synchronously on the teardown path
/// and must hand the session off without blocking.
pub type WalletSessionEndObserver = Box<dyn Fn(WalletSession) + Send + Sync>;

/// Callback a deployer wires with
/// [`MultihopSessionRegistry::set_token_session_end_observer`]. It runs on the
/// connection teardown path, synchronously, so it must hand the serial off
/// (a `try_send`, a spawn) and never block or await.
pub type TokenSessionEndObserver = Box<dyn Fn([u8; TOKEN_SERIAL_LEN]) + Send + Sync>;

/// Told `(from, to)` each time a live token session's lease moves from one
/// serial to another, so the address pool keys the session on the serial a
/// reconnect will present.
pub(crate) type LeaseOwnerSink =
    Box<dyn Fn([u8; TOKEN_SERIAL_LEN], [u8; TOKEN_SERIAL_LEN]) + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SessionKey {
    Wallet(WarrenPubkey),
    TokenSerial(WarrenPubkey),
    /// A route session, keyed by its route serial. Never a token serial: a
    /// route holds no token lease, so it never reaches
    /// [`MultihopSessionRegistry::live_token_serials`].
    Route(WarrenPubkey),
}

impl SessionKey {
    /// The pubkey-shaped value the session is keyed and allocated on.
    fn value(self) -> WarrenPubkey {
        match self {
            Self::Wallet(v) | Self::TokenSerial(v) | Self::Route(v) => v,
        }
    }
}

/// Callback a deployer wires with
/// [`MultihopSessionRegistry::set_route_session_end_observer`]. Same contract
/// as [`TokenSessionEndObserver`]: it runs synchronously on the teardown path
/// and must hand the route serial off without blocking.
pub type RouteSessionEndObserver = Box<dyn Fn([u8; 32]) + Send + Sync>;

impl<C: ClosableConn> Default for MultihopSessionRegistry<C> {
    fn default() -> Self {
        Self {
            live: Mutex::new(HashMap::new()),
            ipv4_to_pubkey: Mutex::new(HashMap::new()),
            token_end_observer: std::sync::OnceLock::new(),
            lease_owner_sink: std::sync::OnceLock::new(),
            lease_moves: Mutex::new(()),
            route: route::RegistryRouteState::default(),
            wallet: wallet::RegistryWalletState::default(),
            wallet_end_observer: std::sync::OnceLock::new(),
        }
    }
}

impl<C: ClosableConn> MultihopSessionRegistry<C> {
    /// Build a shared, empty registry.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Record a live connection admitted under `pubkey`. Called once per
    /// connection, right after the setup gate admits it. Re-registering
    /// the same `(pubkey, conn_id)` overwrites the previous handle (a
    /// sticky reconnect reusing the stable id), which is harmless.
    #[cfg(test)]
    fn register(&self, pubkey: WarrenPubkey, conn_id: ConnId, conn: C) {
        self.register_key(SessionKey::Wallet(pubkey), conn_id, conn);
    }

    #[cfg(test)]
    fn register_token(&self, serial: WarrenPubkey, conn_id: ConnId, conn: C) {
        self.register_key(SessionKey::TokenSerial(serial), conn_id, conn);
    }

    fn register_key(&self, key: SessionKey, conn_id: ConnId, conn: C) {
        let mut live = self.live.lock();
        let conns = live.entry(key).or_default();
        if conns.is_empty() {
            self.route.reset_for_new_session(key);
        }
        conns.insert(conn_id, conn);
    }

    /// Remove one connection from the registry (called from the RAII
    /// [`SessionGuard`] when the handler ends). Idempotent.
    #[cfg(test)]
    fn unregister(&self, pubkey: &WarrenPubkey, conn_id: ConnId) {
        self.unregister_key(SessionKey::Wallet(*pubkey), conn_id);
    }

    fn unregister_key(&self, key: SessionKey, conn_id: ConnId) {
        self.route.detach_control(key, conn_id);
        // One wallet key spans every device of the account on this exit, so
        // a wallet session ends on its own address, not on the key.
        if let SessionKey::Wallet(_) = key
            && let Some(ended) = self.wallet.leave(conn_id)
            && let Some(observer) = self.wallet_end_observer.get()
        {
            observer(ended);
        }
        let mut guard = self.live.lock();
        if let Some(conns) = guard.get_mut(&key) {
            conns.remove(&conn_id);
            if conns.is_empty() {
                guard.remove(&key);
                // The route state goes under `live`: a session registering
                // the same key right after must not lose its fresh state.
                let ended = match key {
                    // The lease the session held last: the rebound one when an
                    // anchor request presented a fresh token.
                    SessionKey::TokenSerial(serial) => Some(
                        self.route
                            .forget_anchor(serial.as_bytes())
                            .unwrap_or(*serial.as_bytes()),
                    ),
                    SessionKey::Route(route_serial) => {
                        self.route.forget_route(route_serial.as_bytes());
                        None
                    }
                    SessionKey::Wallet(_) => None,
                };
                drop(guard);
                self.tombstone_attribution(&key.value(), Instant::now());
                match (key, ended) {
                    (SessionKey::TokenSerial(_), Some(lease)) => {
                        if let Some(observer) = self.token_end_observer.get() {
                            observer(lease);
                        }
                    }
                    (SessionKey::Route(route_serial), _) => {
                        if let Some(observer) = self.route.end_observer() {
                            observer(*route_serial.as_bytes());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Record the `(assigned tunnel IPv4 -> owning account)` pair, called once
    /// the IP is allocated at setup. Bonded connections share one sticky IP, so
    /// re-recording the same pair is a harmless overwrite; a reconnect on the
    /// same IP also revives a tombstoned entry (back to a live session).
    fn record_assigned_ipv4(&self, ipv4: Ipv4Addr, pubkey: WarrenPubkey) {
        self.ipv4_to_pubkey.lock().insert(
            ipv4,
            Ipv4Owner {
                pubkey,
                departed_deadline: None,
            },
        );
    }

    /// Mark every still-live entry owned by `pubkey` as departed at `now`, so it
    /// stays resolvable for [`DEPARTED_ATTRIBUTION_RETENTION`] before a snapshot
    /// reaps it. A graceful disconnect (exit change) leaves an orphan NAT-PMP
    /// lease the reaper reclaims later, unlike a `terminate` revoke which tears
    /// the lease down at once and so clears attribution immediately.
    fn tombstone_attribution(&self, pubkey: &WarrenPubkey, now: Instant) {
        let deadline = now + DEPARTED_ATTRIBUTION_RETENTION;
        for owner in self.ipv4_to_pubkey.lock().values_mut() {
            if &owner.pubkey == pubkey && owner.departed_deadline.is_none() {
                owner.departed_deadline = Some(deadline);
            }
        }
    }

    /// Serials of the anonymous token sessions that hold at least one live
    /// connection right now.
    ///
    /// This is the set a deployer holding a per-serial lease must renew. The
    /// attribution snapshot ([`Self::snapshot_ipv4_to_pubkey_hex`]) is not: it
    /// keeps a departed session for [`DEPARTED_ATTRIBUTION_RETENTION`], so a
    /// lease renewed off it outlives its session by minutes and refuses the
    /// same serial everywhere else in the meantime.
    #[must_use]
    pub fn live_token_serials(&self) -> Vec<[u8; TOKEN_SERIAL_LEN]> {
        let keys: Vec<[u8; TOKEN_SERIAL_LEN]> = self
            .live
            .lock()
            .keys()
            .filter_map(|key| match key {
                SessionKey::TokenSerial(serial) => Some(*serial.as_bytes()),
                SessionKey::Wallet(_) | SessionKey::Route(_) => None,
            })
            .collect();
        // A session an anchor request rebound to a fresh token holds that
        // token's lease now, not the one it was admitted on.
        self.route.lease_serials_of(&keys)
    }

    /// Whether a token session under `serial` holds a live connection. Lets a
    /// deployer that heard a session end check, before releasing its lease,
    /// that the same serial has not reconnected in the meantime.
    #[must_use]
    pub fn is_token_serial_live(&self, serial: &[u8; TOKEN_SERIAL_LEN]) -> bool {
        self.live_token_serials().contains(serial)
    }

    /// Wire the callback told a token serial each time the last live
    /// connection admitted under it ends: the moment a deployer can release
    /// the serial's fleet-wide lease instead of letting it run to its TTL.
    /// A bonded connection leaving while another of the same serial stays up
    /// does not fire it, and wallet sessions never do.
    ///
    /// Set once. Returns `false`, keeping the first, when one is already wired.
    pub fn set_token_session_end_observer(&self, observer: TokenSessionEndObserver) -> bool {
        self.token_end_observer.set(observer).is_ok()
    }

    /// Wire the pool side of a lease move (see [`LeaseOwnerSink`]). Set once;
    /// `false`, keeping the first, when one is already wired.
    pub(crate) fn set_lease_owner_sink(&self, sink: LeaseOwnerSink) -> bool {
        self.lease_owner_sink.set(sink).is_ok()
    }

    /// The wallet-signed sessions the gate admitted that hold at least one
    /// live connection: the set a deployer counting them must renew.
    #[must_use]
    pub fn live_wallet_sessions(&self) -> Vec<WalletSession> {
        self.wallet.live()
    }

    /// Wire the callback told each wallet session the gate admitted once its
    /// last connection ends: the moment a deployer can release its count
    /// instead of letting it lapse. A session the gate refused never fires it.
    ///
    /// Set once. Returns `false`, keeping the first, when one is already wired.
    pub fn set_wallet_session_end_observer(&self, observer: WalletSessionEndObserver) -> bool {
        self.wallet_end_observer.set(observer).is_ok()
    }

    /// Snapshot of `tunnel IPv4 -> 64-char pubkey hex`, consumed by
    /// `port_forward_sync` to attribute NAT-PMP allocations to the owning
    /// subscriber in the admin view. Admin-only surface (behind admin auth).
    #[must_use]
    pub fn snapshot_ipv4_to_pubkey_hex(&self) -> HashMap<Ipv4Addr, String> {
        self.snapshot_ipv4_to_pubkey_hex_at(Instant::now())
    }

    /// Every tunnel address held by the account that holds `ip`, `ip`
    /// included, and just `ip` when the registry does not know it.
    ///
    /// One account can hold several addresses at once, since each of its live
    /// sessions is placed on its own. Anything budgeted per address therefore
    /// needs this grouping to bound a payer rather than a session. Only
    /// addresses come out: the account never leaves this registry, so a
    /// caller cannot log or export it.
    ///
    /// A departed-but-tombstoned address stays in the group: the lease it
    /// left behind is still allocated until the reaper sweeps it, so it still
    /// occupies the account's budget.
    #[must_use]
    pub fn addresses_sharing_owner(&self, ip: Ipv4Addr) -> Vec<Ipv4Addr> {
        self.addresses_sharing_owner_at(ip, Instant::now())
    }

    /// `now`-injected core of [`Self::addresses_sharing_owner`]. It sweeps the
    /// elapsed tombstones like the admin snapshot does, so the map is bounded
    /// by the retention even for a deployer that reads the grouping and never
    /// opens the admin view, and so the reclaim window is the retention rather
    /// than "the retention plus however long until someone looks".
    #[must_use]
    fn addresses_sharing_owner_at(&self, ip: Ipv4Addr, now: Instant) -> Vec<Ipv4Addr> {
        let mut map = self.ipv4_to_pubkey.lock();
        map.retain(|_, owner| owner.departed_deadline.is_none_or(|d| now < d));
        let Some(owner) = map.get(&ip).map(|o| o.pubkey) else {
            return vec![ip];
        };
        map.iter()
            .filter(|(_, o)| o.pubkey == owner)
            .map(|(addr, _)| *addr)
            .collect()
    }

    /// `now`-injected core of [`snapshot_ipv4_to_pubkey_hex`]: lazily drops
    /// tombstoned entries whose retention has elapsed, then returns the rest.
    fn snapshot_ipv4_to_pubkey_hex_at(&self, now: Instant) -> HashMap<Ipv4Addr, String> {
        let mut map = self.ipv4_to_pubkey.lock();
        map.retain(|_, owner| owner.departed_deadline.is_none_or(|d| now < d));
        map.iter()
            .map(|(ip, owner)| (*ip, owner.pubkey.to_hex()))
            .collect()
    }

    /// Force-close every live connection admitted under `pubkey`.
    /// Returns the number of connections closed. Idempotent: a pubkey
    /// with no live connection returns 0. The entry is removed under the
    /// lock first, then the closes happen outside it, so a concurrent
    /// `unregister` from a closing handler cannot deadlock or double-act.
    #[must_use]
    pub fn terminate(&self, pubkey: &WarrenPubkey) -> usize {
        let conns = self
            .live
            .lock()
            .remove(&SessionKey::Wallet(*pubkey))
            .unwrap_or_default();
        self.ipv4_to_pubkey
            .lock()
            .retain(|_, owner| &owner.pubkey != pubkey);
        let n = conns.len();
        for (_id, conn) in conns {
            conn.close_rejected();
        }
        n
    }

    /// Number of distinct client pubkeys with at least one live
    /// connection (ADR 36 §6: the multi-hop "clients remaining" gauge an
    /// operator watches drain to 0). A bonded client opens several
    /// connections under one pubkey but counts once. Aggregate count only,
    /// never a per-client identifier (no-log safe).
    #[must_use]
    pub fn live_client_count(&self) -> usize {
        self.live.lock().len()
    }

    /// Force-close every live connection whose pubkey
    /// `is_still_authorized` rejects, returning how many were closed.
    /// Idempotent, and a no-op for an empty registry.
    ///
    /// This is the local re-evaluation of the admission gate. A subscriber's
    /// `expires_at` used to be consulted only when its setup stream was
    /// admitted, so a session whose subscription lapsed mid-flight kept
    /// tunnelling until the control plane pushed its removal  -  which never
    /// happens while the control plane is unreachable. The exit already holds
    /// the per-entry expiry (and the CRL) locally, so a deployer can re-derive
    /// the same verdict without a poll;
    /// [`ExitTerminateCtx::with_session_registry`] does exactly that on a
    /// timer.
    ///
    /// The predicate is the authority here: it must return `true` for a pubkey
    /// that is still allowed, exactly as `AllowlistHandle::is_allowed_at` does.
    /// It is evaluated for every live wallet pubkey, so it should be cheap and
    /// must not block. Anonymous token sessions retain their admission verdict.
    #[must_use]
    pub fn terminate_where(&self, is_still_authorized: impl Fn(&WarrenPubkey) -> bool) -> usize {
        // Snapshot the doomed pubkeys under the lock, then close outside it:
        // `terminate` takes the same locks, so calling it while holding the
        // key iterator would deadlock.
        let doomed: Vec<WarrenPubkey> = {
            let live = self.live.lock();
            live.keys()
                .filter_map(|key| match key {
                    SessionKey::Wallet(pubkey) if !is_still_authorized(pubkey) => Some(*pubkey),
                    _ => None,
                })
                .collect()
        };
        doomed.iter().map(|pk| self.terminate(pk)).sum()
    }

    /// Per-connection datapath stats for the telemetry sampler (doc 52
    /// §4.2), keyed by each connection's stable id so the sampler can
    /// accumulate monotonic node totals across reconnects. One entry per
    /// live connection that reports stats (a test fake without stats is
    /// skipped). No pubkey leaves this method: it returns opaque
    /// connection ids only, so node-level aggregation stays I2-safe.
    #[must_use]
    pub fn datapath_stats(&self) -> Vec<(ConnId, ConnDatapathStats)>
    where
        C: Clone,
    {
        // Snapshot the connection handles (a cheap Arc bump for the real
        // `quinn::Connection`) under the lock, then query each stat OUTSIDE
        // it: `Connection::stats()` contends with the per-connection IO
        // driver, so holding `live` across all of them would periodically
        // stall the hot register/unregister/terminate path on a busy exit.
        let handles: Vec<(ConnId, C)> = {
            let guard = self.live.lock();
            guard
                .values()
                .flat_map(|conns| conns.iter().map(|(id, conn)| (*id, conn.clone())))
                .collect()
        };
        handles
            .into_iter()
            .filter_map(|(id, conn)| conn.datapath_stats().map(|stats| (id, stats)))
            .collect()
    }

    /// Connected-subscriber real source IPv4s for the Port Fail defense-in-depth
    /// guard (doc 76), EXCLUDING every address in `exclude`.
    ///
    /// A 1-hop client's connection carries its real source IP (what the guard
    /// must drop when it hits another subscriber's forwarded port). A 2-hop
    /// exit-leg instead carries a Warren relay's IP; under Warren's mono-IP
    /// invariant that equals the relay's advertised fleet endpoint, so passing
    /// the fleet endpoint IPs as `exclude` keeps relay IPs out of the set. This
    /// is load-bearing: a relay IP in the drop set would blackhole forwarded-port
    /// access for EVERY client behind that relay (doc 76 section 2). A native-v6
    /// peer is skipped (the guard set is v4-only). The connection handles are
    /// snapshotted under the lock, then read outside it, mirroring
    /// [`Self::datapath_stats`].
    #[must_use]
    pub fn snapshot_ipv4_sources_excluding(
        &self,
        exclude: &std::collections::BTreeSet<Ipv4Addr>,
    ) -> std::collections::BTreeSet<Ipv4Addr>
    where
        C: Clone,
    {
        let handles: Vec<C> = {
            let guard = self.live.lock();
            guard
                .values()
                .flat_map(|conns| conns.values().cloned())
                .collect()
        };
        handles
            .iter()
            .filter_map(|c| c.remote_address())
            .filter_map(ipv4_source_of)
            .filter(|ip| !exclude.contains(ip))
            .collect()
    }
}

/// Extract the IPv4 source of a peer socket address for the Port Fail guard:
/// a native v4 address as-is, a v4-mapped v6 address unmapped to its v4 form,
/// and a genuine v6 address skipped (`None`). Shares the `ipv4_source_of`
/// keying used by the exit's Port-Fail guard set.
#[must_use]
fn ipv4_source_of(addr: std::net::SocketAddr) -> Option<Ipv4Addr> {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

/// RAII guard that removes a connection from the [`MultihopSessionRegistry`]
/// when dropped. Carried in [`ConnSetup`] so the deregistration is tied to
/// the connection handler's lifetime: every exit path (normal close, early
/// return on a pump failure, or a panic unwind) unregisters exactly once,
/// with no manual cleanup call to forget.
struct SessionGuard {
    registry: Arc<MultihopSessionRegistry>,
    key: SessionKey,
    conn_id: ConnId,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry.unregister_key(self.key, self.conn_id);
    }
}

/// How an exit chooses the DAITA machine for each connection it terminates.
///
/// The curated pool must be sampled per connection: the spread of defenses an
/// observer sees across an exit's clients is the reason the pool exists, and one
/// machine shared by every client collapses that spread to a single behaviour.
/// The production path therefore carries the pool ([`Self::Pool`]), not a
/// config. [`Self::Fixed`] is the deterministic variant the datapath tests and a
/// pinned ops investigation need.
#[derive(Clone)]
pub enum DaitaSource {
    /// DAITA off: every connection runs the plain pump at zero overhead.
    Off,
    /// One config for every connection.
    Fixed {
        /// The single machine configuration every connection runs.
        config: warrenguard_wire::DaitaConfig,
        /// Machine family name, surfaced in the per-connection close log.
        name: Option<String>,
    },
    /// Sample the curated pool independently for every connection. `pinned`
    /// holds one family steady (the `--daita-machine` ops lever) while still
    /// re-materialising its machine per connection.
    Pool {
        /// The curated machine pool, sampled once per accepted connection.
        pool: warrenguard_daita::DaitaPool,
        /// When set, hold this one family steady across connections.
        pinned: Option<String>,
    },
}

impl DaitaSource {
    /// Sample `pool` for every connection, optionally pinning one family.
    ///
    /// Returns `None` when the pool is empty, or when `pinned` names an entry
    /// the pool does not carry: an operator typo must fail the exit loudly, not
    /// boot it with DAITA silently off.
    #[must_use]
    pub fn pool(pool: warrenguard_daita::DaitaPool, pinned: Option<String>) -> Option<Self> {
        if pool.is_empty() {
            return None;
        }
        if let Some(name) = pinned.as_deref() {
            // Probe once at construction so the failure surfaces at boot rather
            // than on the first client that happens to connect.
            pool.pick_named_os(name)?;
        }
        Some(Self::Pool { pool, pinned })
    }

    /// One fixed config for every connection.
    #[must_use]
    pub fn fixed(config: warrenguard_wire::DaitaConfig, name: Option<String>) -> Self {
        Self::Fixed { config, name }
    }

    /// Build this connection's [`DaitaPick`]: the exit-side padding state,
    /// the machine name to log, and the wire config to advertise in the
    /// `IpAssign` grant. All three come from the SAME draw, so the spec the
    /// client is told to drive is exactly the machine padding the exit's
    /// downlink.
    ///
    /// A failure to materialise the picked machine degrades that single
    /// connection to the plain pump rather than dropping the client; the
    /// pick then carries no config, so the exit never advertises a defense
    /// it is not running.
    #[must_use]
    pub fn pick_for_connection(&self) -> DaitaPick {
        let (config, name) = match self {
            Self::Off => return DaitaPick::disabled(),
            Self::Fixed { config, name } => (config.clone(), name.clone()),
            Self::Pool { pool, pinned } => match pinned.as_deref() {
                Some(name) => match pool.pick_named_os(name) {
                    Some(cfg) => (cfg, Some(name.to_owned())),
                    None => return DaitaPick::disabled(),
                },
                None => match pool.pick_with_name_os() {
                    Some((name, cfg)) => (cfg, Some(name.to_owned())),
                    None => return DaitaPick::disabled(),
                },
            },
        };
        if !config.is_enabled() {
            return DaitaPick::disabled();
        }
        match DaitaState::from_config(&config, Instant::now()) {
            Ok(state) => DaitaPick {
                state,
                name,
                config: Some(config),
            },
            Err(e) => {
                tracing::warn!(error = %e, "failed to build DaitaState; this connection runs without DAITA");
                DaitaPick::disabled()
            }
        }
    }
}

/// One connection's DAITA draw. `config` is `Some` exactly when `state` is
/// an enabled machine: the two are inseparable so the exit can only ever
/// advertise (`IpAssign.daita_spec`) the defense it actually drives on its
/// downlink.
pub struct DaitaPick {
    /// Exit-side padding state for this connection's pump.
    pub state: DaitaState,
    /// Machine family name, surfaced in the per-connection close log.
    pub name: Option<String>,
    /// The wire spec to grant a `wants_daita` client, `None` when this
    /// connection runs no machine.
    pub config: Option<warrenguard_wire::DaitaConfig>,
}

impl DaitaPick {
    fn disabled() -> Self {
        Self {
            state: DaitaState::disabled(),
            name: None,
            config: None,
        }
    }
}

/// Identity a terminated session's bandwidth budget is keyed on. All
/// connections and devices admitted under one key share ONE budget per
/// direction: that sharing is the point of per-identity keying (a wallet
/// cannot multiply its cap by opening more connections).
///
/// The two variants never collide even on identical bytes, which is what
/// makes exemptions wallet-only BY TYPE: a policy override is fed as a
/// [`SessionRateKey::Wallet`], so an anonymous v7 serial can never match
/// one and always runs the network default.
///
/// No `Debug`: both variants carry identity material (no-log discipline).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionRateKey {
    /// v6 wallet-authenticated session: the account pubkey bytes.
    Wallet([u8; 32]),
    /// v7 anonymous session: the admitted token serial.
    TokenSerial([u8; 32]),
    /// v7 anonymous session whose token's issuer key names a rate class: the
    /// serial, and the class it runs instead of the network default.
    ClassedSerial([u8; TOKEN_SERIAL_LEN], RateOverride),
    /// Route session admitted against an anchor: its route serial. Runs the
    /// network default like a token session.
    RouteSerial([u8; 32]),
}

/// Cadence of the idle-bucket sweep spawned by
/// [`ExitTerminateCtx::with_session_rate_policy`].
const SESSION_RATE_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// A key idle this long has fully refilled its burst budget, so dropping
/// its buckets changes nothing for it and bounds memory across churn.
const SESSION_RATE_IDLE_TTL: Duration = Duration::from_secs(600);

/// Runtime-updatable per-session bandwidth policy for the terminating
/// pumps: a network default plus per-WALLET overrides (raise, lower, or
/// exempt). `Clone` is a handle clone (shared state), so the deployer keeps
/// one clone for its refresh loop and hands another to
/// [`ExitTerminateCtx::with_session_rate_policy`]; every
/// [`Self::set_policy`] reaches live sessions on their next packet, no
/// reconnect involved (in-flight burst budgets restart full, see
/// [`RatePolicyHandle::set_policy`]).
///
/// Uplink and downlink are enforced independently, each with a full budget
/// at the same resolved spec (a "20 Mbps" policy caps each direction at
/// 20 Mbps, it is not a shared aggregate).
///
/// A fresh handle is empty (no default, no overrides) and admits
/// everything until first fed.
#[derive(Clone, Default)]
pub struct SessionRatePolicy {
    up: RatePolicyHandle<SessionRateKey>,
    down: RatePolicyHandle<SessionRateKey>,
}

impl SessionRatePolicy {
    /// An empty policy: everything unlimited until [`Self::set_policy`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the whole policy: `default` applies to every session
    /// (wallet or anonymous serial), `wallet_overrides` to wallet sessions
    /// only. Applied to both directions; each direction's live budgets
    /// reset on the swap.
    pub fn set_policy(
        &self,
        default: Option<RateSpec>,
        wallet_overrides: impl IntoIterator<Item = ([u8; 32], RateOverride)>,
    ) {
        let overrides: HashMap<SessionRateKey, RateOverride> = wallet_overrides
            .into_iter()
            .map(|(wallet, o)| (SessionRateKey::Wallet(wallet), o))
            .collect();
        self.up.set_policy(default, overrides.clone());
        self.down.set_policy(default, overrides);
    }

    /// The current network default, `None` when uncapped.
    #[must_use]
    pub fn default_spec(&self) -> Option<RateSpec> {
        self.up.default_spec()
    }

    /// The spec `key` runs under the current policy, `None` when unlimited.
    #[must_use]
    pub fn resolve(&self, key: &SessionRateKey) -> Option<RateSpec> {
        match key {
            SessionRateKey::ClassedSerial(_, RateOverride::Limit(spec)) => Some(*spec),
            SessionRateKey::ClassedSerial(_, RateOverride::Unlimited) => None,
            _ => self.up.resolve(key),
        }
    }

    /// Uplink admission: consume `bytes` from `key`'s uplink budget,
    /// `false` when the packet must be dropped.
    pub(crate) fn admits_uplink(&self, key: &SessionRateKey, bytes: usize) -> bool {
        Self::admits(&self.up, key, bytes)
    }

    /// Downlink admission, independent budget from the uplink.
    pub(crate) fn admits_downlink(&self, key: &SessionRateKey, bytes: usize) -> bool {
        Self::admits(&self.down, key, bytes)
    }

    fn admits(
        direction: &RatePolicyHandle<SessionRateKey>,
        key: &SessionRateKey,
        bytes: usize,
    ) -> bool {
        match key {
            SessionRateKey::ClassedSerial(_, class) => {
                direction.try_consume_carried_at(key, bytes as u64, *class, Instant::now())
            }
            _ => direction.try_consume(key, bytes as u64),
        }
    }

    /// Drops per-key buckets idle for at least `idle` before `now`, both
    /// directions. Driven by the sweep task
    /// [`ExitTerminateCtx::with_session_rate_policy`] spawns; public so a
    /// deployer embedding the handle elsewhere can run its own cadence.
    pub fn sweep_idle(&self, idle: Duration, now: Instant) {
        self.up.retain_active(idle, now);
        self.down.retain_active(idle, now);
    }
}

/// Shared per-listener state for exit-side multi-hop termination, cloned
/// into each accepted connection. Lets the standalone exit listener and
/// the unified `:443` dispatcher run the identical termination path
/// (build per-conn `DaitaState`, run setup + datagram pump, release IP)
/// without duplicating that body.
#[derive(Clone)]
pub struct ExitTerminateCtx<T: PacketDevice + Clone> {
    cache: Arc<SessionCache>,
    /// The classical seal key, and the previous generation of both seal
    /// keys while its overlap lasts ([`Self::with_previous_seal_keys`]).
    privkey: Arc<ClassicalSealKeys>,
    exit_id: ExitId,
    tun: T,
    daita: Arc<DaitaSource>,
    ip_allocator: Arc<Mutex<IpAllocator>>,
    /// Multi-hop `/v2` dual-stack: the IPv6 pool allocator. `None` keeps
    /// the exit IPv4-only (a v2 client then gets `ipv6: None` back and
    /// stays v4-only, firewall keeps native v6 blocked - no leak).
    ip_allocator_v6: Option<Arc<Mutex<IpAllocatorV6>>>,
    router: Arc<MultihopTunRouter>,
    /// TUN queues connections write their uplink onto. One entry (the primary
    /// `tun`) in the single-queue default; N entries when the deployer opens an
    /// `IFF_MULTI_QUEUE` TUN and calls [`Self::with_extra_tun_queues`]. Each
    /// accepted connection is pinned round-robin to one queue via
    /// [`Self::pick_uplink_tun`], so N connections write to N distinct kernel
    /// fds in parallel instead of contending on one. `Arc` so the per-connection
    /// ctx clone is a refcount bump, not a Vec copy.
    uplink_queues: Arc<Vec<T>>,
    /// Round-robin cursor over `uplink_queues`, shared across the per-connection
    /// ctx clones (hence `Arc`) so connections spread across the queues instead
    /// of every clone starting at 0 and piling onto queue 0.
    next_uplink: Arc<std::sync::atomic::AtomicUsize>,
    /// Exit allowlist gate. `Some` in strict mode (warren-api configured):
    /// a client must assert an allowlisted account pubkey before it is
    /// granted a tunnel IP. `None` in permissive/bench mode admits any
    /// client.
    allowlist: Option<AllowlistHandle>,
    /// Live-session registry for mid-session revocation teardown. `Some`
    /// only in the production dispatcher (set via
    /// [`ExitTerminateCtx::with_session_registry`]); when `None` a
    /// revoked pubkey is merely denied at its next setup (no force-close
    /// of the in-flight connection). Bench/test entry points leave it
    /// `None`.
    session_registry: Option<Arc<MultihopSessionRegistry>>,
    /// Exit-wide drain watch (ADR 36 soft maintenance signal). `Some` only
    /// when the production dispatcher wires it via
    /// [`ExitTerminateCtx::with_drain_rx`]; bench/test/standalone entry
    /// points leave it `None` (no drain emission). Each terminated `/v1`
    /// connection clones the receiver and parks on it, and each `/v2` one
    /// too when [`ExitTerminateCtx::with_v2_drain_signal`] is on.
    drain_rx: Option<watch::Receiver<Option<DrainAdvisory>>>,
    /// v7 anonymous session-token admitter (doc 64). `Some` only when the
    /// production dispatcher wires it via [`ExitTerminateCtx::with_token_admitter`]:
    /// a client presenting an [`warrenguard_multihop::WarrenControlMessage::IpRequestV7`]
    /// is then admitted by verifying + spending a token offline (the exit never
    /// learns the wallet). `None` refuses v7 (the exit stays wallet-authenticated).
    token_admitter: Option<Arc<dyn SessionTokenAdmitter>>,
    /// Gate for new wallet-signed sessions. `Some` only when the deployer
    /// wires it via [`ExitTerminateCtx::with_wallet_session_gate`], together
    /// with a session registry; `None` serves every authorized wallet setup.
    wallet_gate: Option<Arc<dyn WalletSessionGate>>,
    /// Route admission policy (route sessions and anchor registrations).
    /// `Some` only when the deployer wires it via
    /// [`ExitTerminateCtx::with_route_admitter`]; `None` answers every route
    /// request `RouteRejected{not offered}` and every anchor request
    /// `RouteAnchorAck{not eligible}`.
    route_admitter: Option<route::RouteGate>,
    /// Per-session bandwidth policy (doc: [`SessionRatePolicy`]). `Some`
    /// only when the deployer wires it via
    /// [`ExitTerminateCtx::with_session_rate_policy`]; `None` (the default,
    /// every existing entry point) runs the pumps with zero rate-limit
    /// overhead.
    session_rate: Option<SessionRatePolicy>,
    /// Exit-wide setup freshness state (the recent setup keys) and the
    /// session binding policy. See [`Self::with_session_binding_policy`].
    freshness: binding::SetupFreshness,
    /// Post-quantum (`/v2` X-Wing) session cache. Always built when the crate is
    /// compiled with `pq-hpke`; it only ever holds entries once an X-Wing secret
    /// is also attached (see `xwing_secret`).
    #[cfg(feature = "pq-hpke")]
    pq_cache: Arc<PqSessionCache>,
    /// The exit's long-lived X-Wing recipient SECRET, derived from its identity
    /// ([`derive_exit_xwing_from_identity`]). `Some` makes the exit PQ-capable:
    /// it can decapsulate `/v2` setup frames. `None` (the default) drops `/v2`
    /// frames, so a classical-only exit is unchanged.
    #[cfg(feature = "pq-hpke")]
    xwing_secret: Option<Arc<XWingRecipientSecretKey>>,
    /// Whether `/v2` sessions get the drain signal. Off by default; see
    /// [`ExitTerminateCtx::with_v2_drain_signal`].
    #[cfg(feature = "pq-hpke")]
    v2_drain_signal: bool,
}

impl<T: PacketDevice + Clone> ExitTerminateCtx<T> {
    /// Build the shared termination state, spawning the single TUN -> per-IP
    /// downlink router pump (the one-reader-fans-out model every terminating
    /// entry point uses).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        exit_x25519_privkey: WarrenKemPrivateKey,
        exit_id: ExitId,
        tun: T,
        daita_config: Option<warrenguard_wire::DaitaConfig>,
        daita_machine_name: Option<String>,
        ip_allocator: Arc<Mutex<IpAllocator>>,
        ip_allocator_v6: Option<Arc<Mutex<IpAllocatorV6>>>,
        allowlist: Option<AllowlistHandle>,
    ) -> Self {
        let router = Arc::new(MultihopTunRouter::default());
        tokio::spawn(pump_multihop_tun_router(tun.clone(), router.clone()));
        // One patrol for the whole router, never one per TUN queue: it walks
        // the route table, which the queues share.
        tokio::spawn(patrol_stale_downlinks(router.clone()));
        Self {
            cache: Arc::new(SessionCache::new()),
            privkey: Arc::new(ClassicalSealKeys::new(exit_x25519_privkey)),
            exit_id,
            uplink_queues: Arc::new(vec![tun.clone()]),
            next_uplink: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            tun,
            daita: Arc::new(match daita_config {
                Some(config) if config.is_enabled() => {
                    DaitaSource::fixed(config, daita_machine_name)
                }
                _ => DaitaSource::Off,
            }),
            ip_allocator,
            ip_allocator_v6,
            router,
            allowlist,
            session_registry: None,
            drain_rx: None,
            token_admitter: None,
            wallet_gate: None,
            route_admitter: None,
            session_rate: None,
            freshness: binding::SetupFreshness::new(),
            #[cfg(feature = "pq-hpke")]
            pq_cache: Arc::new(PqSessionCache::new()),
            #[cfg(feature = "pq-hpke")]
            xwing_secret: None,
            #[cfg(feature = "pq-hpke")]
            v2_drain_signal: false,
        }
    }

    /// Attach `extra` `IFF_MULTI_QUEUE` TUN queues (beyond the primary passed to
    /// [`Self::new`]) so the exit runs one downlink reader task per queue and
    /// spreads per-connection uplink writes across all queues. Wired by the
    /// deployer from `warrenguard_config::knobs::exit_tun_queues()`: it opens N
    /// queues with `RealTun::create_multi_queue_named`, keeps queue 0 as the
    /// `new` primary, and hands the rest here.
    ///
    /// A downlink router reader is spawned for each extra queue, matching
    /// `new`'s primary reader. Passing an empty `extra` is a no-op, so the
    /// single-queue default is byte-identical.
    #[must_use]
    pub fn with_extra_tun_queues(mut self, extra: Vec<T>) -> Self {
        if extra.is_empty() {
            return self;
        }
        for q in &extra {
            tokio::spawn(pump_multihop_tun_router(q.clone(), self.router.clone()));
        }
        let mut queues = Vec::with_capacity(self.uplink_queues.len() + extra.len());
        queues.extend(self.uplink_queues.iter().cloned());
        queues.extend(extra);
        self.uplink_queues = Arc::new(queues);
        self
    }

    /// The TUN queue this connection writes its uplink onto: round-robin across
    /// the opened queues so N connections spread over N kernel fds. Collapses to
    /// the single primary `tun` when only one queue is open (the default), so
    /// the single-queue path picks exactly the historic handle.
    fn pick_uplink_tun(&self) -> T {
        let n = self.uplink_queues.len();
        if n <= 1 {
            return self.tun.clone();
        }
        let i = self
            .next_uplink
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % n;
        self.uplink_queues[i].clone()
    }

    /// Number of TUN queues this ctx fans out over (1 = single-queue default).
    #[must_use]
    pub fn tun_queue_count(&self) -> usize {
        self.uplink_queues.len()
    }

    /// Sample the curated DAITA pool independently for every connection this
    /// ctx terminates (the production path).
    ///
    /// Returns `None` when the pool is empty or `pinned` names an entry the
    /// pool does not carry, so the caller fails the exit at boot instead of
    /// serving with DAITA quietly off.
    #[must_use]
    pub fn with_daita_pool(
        mut self,
        pool: warrenguard_daita::DaitaPool,
        pinned: Option<String>,
    ) -> Option<Self> {
        self.daita = Arc::new(DaitaSource::pool(pool, pinned)?);
        Some(self)
    }

    /// This connection's DAITA draw (padding state, log name, and the spec
    /// to grant a `wants_daita` client). Called once per accepted
    /// connection, so a pool-backed ctx hands each client an independently
    /// sampled machine.
    #[must_use]
    pub fn daita_for_connection(&self) -> DaitaPick {
        self.daita.pick_for_connection()
    }

    /// Attach the exit's X-Wing recipient SECRET (from
    /// [`derive_exit_xwing_from_identity`]) so this exit terminates post-quantum
    /// `/v2` connections. Builder (like [`Self::with_session_registry`]) so the
    /// existing `new(...)` call sites keep the classical-only `None` default.
    #[cfg(feature = "pq-hpke")]
    #[must_use]
    pub fn with_xwing_secret(mut self, secret: Arc<XWingRecipientSecretKey>) -> Self {
        self.xwing_secret = Some(secret);
        self
    }

    /// Keep opening sessions sealed to the previous generation of this exit's
    /// seal keys until `previous`'s deadline, after a rotation: the key a
    /// client seals to comes from its last directory, which still names the
    /// previous generation until it fetches the next one.
    #[must_use]
    pub fn with_previous_seal_keys(mut self, previous: PreviousSealKeys) -> Self {
        self.privkey = Arc::new(self.privkey.with_previous(previous));
        self
    }

    /// Open sessions sealed to the seal keys this exit draws at random and
    /// certifies with its node key, before the seed-derived ones. The
    /// deployer keeps `rotation` turning ([`SealRotation::rotate_if_due`]),
    /// persists it and publishes the current statement.
    #[must_use]
    pub fn with_seal_rotation(mut self, rotation: Arc<SealRotation>) -> Self {
        self.privkey = Arc::new(self.privkey.with_rotation(rotation));
        self
    }

    /// Give `/v2` sessions the drain signal `/v1` sessions always get: the
    /// sealed `ExitDraining` advisory while the exit drains, then the drain
    /// close at the deadline. Without it a draining exit refuses new
    /// connections but leaves established `/v2` sessions alone until the
    /// process stops. Off by default because a client that reacts to the
    /// advisory by dropping its tunnel and redialling the drained exit,
    /// which refuses it until the restart, loses far more than the restart
    /// alone costs it; turn it on once the clients served handle the advisory.
    #[cfg(feature = "pq-hpke")]
    #[must_use]
    pub fn with_v2_drain_signal(mut self) -> Self {
        self.v2_drain_signal = true;
        self
    }

    /// The PQ setup material to thread into the setup path, or `None` when this
    /// exit is classical-only (no X-Wing secret attached).
    #[cfg(feature = "pq-hpke")]
    fn pq_setup(&self) -> Option<PqSetup> {
        self.xwing_secret.as_ref().map(|secret| PqSetup {
            cache: self.pq_cache.clone(),
            secret: secret.clone(),
            previous: self.privkey.previous().cloned(),
            rotation: self.privkey.rotation().cloned(),
            drain_signal: self.v2_drain_signal,
        })
    }

    /// Attach a [`SessionTokenAdmitter`] so this exit admits v7 anonymous
    /// session-token clients ([`warrenguard_multihop::WarrenControlMessage::IpRequestV7`]).
    /// Injected by the exit binary (it owns the control-plane API client the
    /// admitter spends serials against); `None` keeps the exit v6-only.
    #[must_use]
    pub fn with_token_admitter(mut self, admitter: Option<Arc<dyn SessionTokenAdmitter>>) -> Self {
        self.token_admitter = admitter;
        self
    }

    /// Attach a [`WalletSessionGate`] so each new wallet-signed session is
    /// admitted by the deployer's fleet-wide count before it gets an address.
    /// Takes effect only beside a session registry
    /// ([`Self::with_session_registry`]), which tracks the sessions the gate
    /// admitted so the deployer can renew and release them.
    #[must_use]
    pub fn with_wallet_session_gate(mut self, gate: Option<Arc<dyn WalletSessionGate>>) -> Self {
        self.wallet_gate = gate;
        self
    }

    /// Attach a [`RouteAdmitter`] so this exit admits route sessions
    /// (`IpRequestRoute`) and forwards the anchor registrations of its v7 main
    /// sessions. Injected by the exit binary, which owns the control-plane
    /// client; `None` keeps route admission off.
    #[must_use]
    pub fn with_route_admitter(mut self, admitter: Option<Arc<dyn RouteAdmitter>>) -> Self {
        self.route_admitter = admitter.map(route::RouteGate::new);
        self
    }

    /// Set what the exit does with a setup that carries no time (doc 116).
    /// [`SessionBindingPolicy::AcceptLegacy`] (the default) admits it unbound,
    /// as every client before session binding needs;
    /// [`SessionBindingPolicy::RequireBound`] refuses it, once a client floor
    /// that sends dated requests is recorded. Dated setups are checked and
    /// bound under either policy.
    #[must_use]
    pub fn with_session_binding_policy(mut self, policy: SessionBindingPolicy) -> Self {
        self.freshness.policy = policy;
        self
    }

    /// Set what the exit does with a setup that presents neither a token nor
    /// a route. [`LegacySetupPolicy::Gate`] (the default) leaves it to the
    /// allowlist, and admits it on an exit without one;
    /// [`LegacySetupPolicy::Refuse`] refuses it before the allowlist is read,
    /// with the sealed refusal its request reads, so an exit that admits only
    /// tokens and routes never looks up an account key and stays strict once
    /// it holds no allowlist.
    #[must_use]
    pub fn with_legacy_setup_policy(mut self, policy: LegacySetupPolicy) -> Self {
        self.freshness.legacy_setups = policy;
        self
    }

    /// Set the weakest suite a setup may be sealed with (the exit's seal
    /// floor). The default, [`KemSuite::Dhkem`], accepts the classical `/v1`
    /// seal as every exit always has; [`KemSuite::XWing768`] refuses a `/v1`
    /// setup before admission with the sealed `SetupRefused` seal-suite
    /// detail (a legacy undated request gets the plain refusal it reads),
    /// which a client reports as an update requirement. Every setup is counted
    /// by suite in `warren_exit_setup_seal_total`
    /// ([`crate::metrics::setup_seal_snapshot`]), the series that says when
    /// the floor can be raised.
    ///
    /// A floor above [`KemSuite::Dhkem`] needs an exit that terminates `/v2`
    /// (the `pq-hpke` feature and [`Self::with_xwing_secret`]); without both it
    /// refuses every setup.
    #[must_use]
    pub fn with_min_seal_suite(mut self, min_seal_suite: KemSuite) -> Self {
        #[cfg(not(feature = "pq-hpke"))]
        if min_seal_suite > KemSuite::Dhkem {
            tracing::warn!(
                floor = min_seal_suite.text_id(),
                "multihop: seal floor above the classical suite on a build without pq-hpke; every setup will be refused"
            );
        }
        self.freshness.min_seal_suite = min_seal_suite;
        self
    }

    /// The seal suites this exit accepts a setup under, strongest first: the
    /// classical `/v1` seal, the post-quantum `/v2` seal once the exit
    /// terminates it (the `pq-hpke` feature and [`Self::with_xwing_secret`]),
    /// and neither below the floor ([`Self::with_min_seal_suite`]).
    #[must_use]
    pub fn accepted_seal_suites(&self) -> Vec<KemSuite> {
        #[cfg(feature = "pq-hpke")]
        let post_quantum = self.xwing_secret.is_some();
        #[cfg(not(feature = "pq-hpke"))]
        let post_quantum = false;
        let terminated = [
            Some(KemSuite::Dhkem),
            post_quantum.then_some(KemSuite::XWing768),
        ];
        let mut suites: Vec<KemSuite> = terminated
            .into_iter()
            .flatten()
            .filter(|suite| *suite >= self.freshness.min_seal_suite)
            .collect();
        suites.sort_unstable_by(|a, b| b.cmp(a));
        suites
    }

    /// Attach a [`SessionRatePolicy`] so every session this ctx terminates
    /// runs under it (both `/v1` and `/v2` pumps, both directions). The
    /// deployer keeps a clone of the SAME handle and feeds it from its
    /// refresh loop; updates reach live sessions without a reconnect.
    /// Builder (like [`Self::with_session_registry`]) so the existing
    /// `new(...)` call sites keep the `None` default and pay nothing.
    ///
    /// Spawns the periodic idle-bucket sweep for the handle, so a churning
    /// population of keys cannot grow the bucket maps without end.
    #[must_use]
    pub fn with_session_rate_policy(mut self, policy: SessionRatePolicy) -> Self {
        let sweeper = policy.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SESSION_RATE_SWEEP_INTERVAL).await;
                sweeper.sweep_idle(SESSION_RATE_IDLE_TTL, Instant::now());
            }
        });
        self.session_rate = Some(policy);
        self
    }

    /// Attach a [`MultihopSessionRegistry`] so a mid-session revocation
    /// (allowlist removal or CRL) force-closes this client's in-flight
    /// connection instead of waiting for its next reconnect. The
    /// dispatcher spawns the matching revocation consumer that calls
    /// [`MultihopSessionRegistry::terminate`]. Builder rather than a
    /// `new` argument so the many existing `new(...)` call sites (tests,
    /// bench, single-tenant listener) stay unchanged and keep the `None`
    /// default.
    ///
    /// When an [`AllowlistHandle`] is also attached (it is, in strict mode:
    /// [`Self::new`] takes it), this also spawns the LOCAL expiry sweep. The
    /// control-plane broadcast only fires on a payload the exit actually
    /// receives, so without the sweep a session admitted moments before its
    /// `expires_at` keeps tunnelling through a control-plane outage  -  the
    /// egress window is then bounded by the client instead of by the
    /// subscription. The sweep re-derives the admission verdict from state the
    /// exit already holds, so it is independent of any poll landing.
    #[must_use]
    pub fn with_session_registry(mut self, registry: Arc<MultihopSessionRegistry>) -> Self {
        if let Some(allowlist) = self.allowlist.clone() {
            spawn_allowlist_expiry_sweep(registry.clone(), allowlist);
        }
        // Wired here, unconditionally, rather than left to the deployer: a
        // pool that keeps a refreshed session under its admission serial
        // turns every reconnect after an epoch boundary into a stranger,
        // which loses the client its address and its port forwards.
        let v4 = Arc::clone(&self.ip_allocator);
        let v6 = self.ip_allocator_v6.clone();
        let wired = registry.set_lease_owner_sink(Box::new(move |from, to| {
            v4.lock().transfer_owner(from, to);
            if let Some(v6) = &v6 {
                v6.lock().transfer_owner(from, to);
            }
        }));
        if !wired {
            tracing::warn!(
                "session registry already wired to another exit context's address pools; \
                 its lease moves keep updating those"
            );
        }
        self.session_registry = Some(registry);
        self
    }

    /// Attach the exit-wide drain watch (ADR 36). When the operator marks
    /// this exit for maintenance, the backend heartbeat publishes a
    /// [`DrainAdvisory`] on the matching `watch::Sender`; every per-conn
    /// handler then emits the soft ExitDraining signal and hard-closes at
    /// the deadline (a `/v2` one only with [`Self::with_v2_drain_signal`]). Builder (like [`Self::with_session_registry`]) so the
    /// bench/test/standalone `new(...)` call sites keep the `None` default.
    #[must_use]
    pub fn with_drain_rx(mut self, drain_rx: watch::Receiver<Option<DrainAdvisory>>) -> Self {
        self.drain_rx = Some(drain_rx);
        self
    }

    /// This listener's own `exit_id`. The unified dispatcher compares it
    /// against each frame's cleartext routing tag to decide
    /// terminate-locally vs forward.
    pub fn exit_id(&self) -> ExitId {
        self.exit_id
    }

    /// Read-only handle over this dispatcher's live tunnel IPv4s, for the
    /// NAT-PMP orphan reaper to diff against the allocator. Cheap to clone
    /// (shares the router `Arc`); call before moving `self` into the serve
    /// loop, which never returns until shutdown.
    #[must_use]
    pub fn active_tunnel_ipv4s(&self) -> ActiveTunnelIpv4s {
        ActiveTunnelIpv4s(self.router.clone())
    }
}

/// Cloneable, read-only view of the multi-hop dispatcher's live tunnel IPv4s
/// (the keys of its downlink [`RouteTable`]). Decouples the NAT-PMP orphan
/// reaper from the private router type while keeping the snapshot a cheap
/// lock-and-copy.
#[derive(Clone)]
pub struct ActiveTunnelIpv4s(Arc<MultihopTunRouter>);

impl ActiveTunnelIpv4s {
    /// Snapshot of the tunnel IPv4s that currently hold a live session.
    #[must_use]
    pub fn snapshot(&self) -> std::collections::HashSet<Ipv4Addr> {
        self.0.active_ipv4s()
    }
}

/// Terminate one accepted connection locally: build its per-conn
/// `DaitaState`, run the setup phase from `source`, pump datagrams, then
/// release the allocated IP. Shared by the standalone exit listener
/// (`source = AcceptFromConn`) and the unified `:443` dispatcher
/// (`source = PreRead`, when `frame.exit_id == self`).
pub async fn terminate_connection<T>(
    conn: Connection,
    source: SetupSource,
    ctx: ExitTerminateCtx<T>,
) where
    T: PacketDevice + Clone,
{
    // Drain admission gate (ADR 36 §5.5 fail-fast): while the exit is
    // drained, refuse NEW connections outright with the same frozen close
    // code the deadline hard-close uses, so a client reconnecting to a
    // draining exit fails fast and re-selects another exit instead of
    // landing "connected with no egress". Established sessions are NOT
    // touched here: their drain emitter handles the soft signal and the
    // deadline backstop.
    if ctx
        .drain_rx
        .as_ref()
        .is_some_and(|rx| rx.borrow().is_some())
    {
        conn.close(VarInt::from_u32(WARREN_MH_DRAINING), &[]);
        return;
    }
    // Defer allocation into the pump so the first decoded plaintext may
    // carry an `IpRequest` with a client pubkey (sticky reservations
    // across reconnects). The parent owns `conn_id` and calls
    // `release(conn_id)` after the handler joins; release is idempotent
    // on unknown conn ids, so the unconditional call is safe even when
    // allocation never happened.
    let conn_id: ConnId = conn.stable_id() as ConnId;
    // Two clients of the same exit must not share one maybenot machine.
    let daita_pick = ctx.daita_for_connection();
    serve_terminating_connection(
        conn,
        ctx.privkey.clone(),
        ctx.exit_id,
        ctx.cache.clone(),
        // Round-robin the connection onto one of the opened TUN queues so its
        // uplink writes parallelize across kernel fds (single-queue hands out
        // the primary `tun`).
        ctx.pick_uplink_tun(),
        daita_pick,
        ctx.ip_allocator.clone(),
        ctx.ip_allocator_v6.clone(),
        conn_id,
        ctx.router.clone(),
        source,
        ctx.allowlist.clone(),
        ctx.session_registry.clone(),
        ctx.drain_rx.clone(),
        ctx.token_admitter.clone(),
        ctx.wallet_gate.clone(),
        ctx.route_admitter.clone(),
        ctx.session_rate.clone(),
        ctx.freshness.clone(),
        #[cfg(feature = "pq-hpke")]
        ctx.pq_setup(),
    )
    .await;
    ctx.ip_allocator.lock().release(conn_id);
    // `/v2` dual-stack: release the v6 lease too so its interface ID
    // returns to the recycle queue (and the sticky binding survives for
    // a reconnect of the same pubkey).
    if let Some(alloc6) = ctx.ip_allocator_v6.as_ref() {
        alloc6.lock().release(conn_id);
    }
}

/// The pool the exit allocates from, as the destination gate needs it. Read
/// from the allocators themselves rather than from a constant, so a deployer
/// running the engine on its own subnet gets its own pool policy and the
/// engine carries no address literal.
fn tunnel_pool(v4: &Arc<Mutex<IpAllocator>>, v6: Option<&Arc<Mutex<IpAllocatorV6>>>) -> TunnelPool {
    let pool = {
        let alloc = v4.lock();
        alloc.service_prefixes_v4().iter().fold(
            TunnelPool::new(alloc.network(), alloc.prefix_len(), alloc.gateway()),
            |pool, &(network, prefix_len)| pool.with_v4_services(network, prefix_len),
        )
    };
    match v6 {
        None => pool,
        Some(alloc6) => {
            let alloc6 = alloc6.lock();
            pool.with_v6(alloc6.network(), alloc6.gateway())
        }
    }
}

/// Attach this connection's inbound-activity counter to its freshly
/// registered downlink route(s), and if it took over an inner IP already
/// held by other connection(s) (a sticky reconnect or a same-pubkey
/// collision), arm a one-shot re-check that evicts any predecessor whose
/// peer has since gone silent.
///
/// Why a re-check and not an immediate eviction: a genuinely live
/// same-pubkey session (two devices on one wallet, both active) shares the
/// same sticky IP and must keep serving; only a predecessor whose client
/// stopped feeding it is dead. The check runs off the datapath (spawned,
/// once per takeover) so the per-packet fast path pays nothing.
///
/// What tells them apart is deliberately NOT application traffic alone. A
/// live client with nothing to send is silent for seconds at a time, and
/// convicting it took its learned flows away and black-holed it for the
/// rest of its life (2026-08-02, reproduced on two exits). The verdict
/// therefore rests on the QUIC connection: closed means dead now, and only
/// a peer that sends nothing at all for the whole window, keep-alives
/// included, is convicted on silence.
fn arm_takeover_recheck(
    router: &Arc<MultihopTunRouter>,
    down_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    assigned_ip: Ipv4Addr,
    assigned_ip_v6: Option<Ipv6Addr>,
    activity: &Arc<AtomicU64>,
    peer: Option<Arc<dyn PeerLiveness>>,
) {
    router.attach_liveness(assigned_ip, down_tx, activity.clone(), peer.clone());
    let mut predecessors_v4 = router.snapshot_predecessors(assigned_ip, down_tx);
    let mut predecessors_v6 = Vec::new();
    if let Some(ip6) = assigned_ip_v6 {
        router.attach_liveness_v6(ip6, down_tx, activity.clone(), peer);
        predecessors_v6 = router.snapshot_predecessors_v6(ip6, down_tx);
    }
    if predecessors_v4.is_empty() && predecessors_v6.is_empty() {
        return;
    }
    // Make the takeover visible for the next investigator: counts only, no
    // address or pubkey (the exit's no-log discipline). The 2026-07-16
    // black-hole was silent precisely because this collision left no trace.
    tracing::debug!(
        v4 = predecessors_v4.len(),
        v6 = predecessors_v6.len(),
        "multihop: sticky-IP takeover, existing downlink owner(s) present; stale re-check armed"
    );
    let router = router.clone();
    tokio::spawn(async move {
        let mut evicted = Evictions::default();
        tokio::time::sleep(TAKEOVER_FIRST_LOOK).await;
        evicted.merge(router.evict_stale_predecessors(assigned_ip, &mut predecessors_v4, false));
        if let Some(ip6) = assigned_ip_v6 {
            evicted.merge(router.evict_stale_predecessors_v6(ip6, &mut predecessors_v6, false));
        }
        for round in 1..=TAKEOVER_STALE_ROUNDS {
            if predecessors_v4.is_empty() && predecessors_v6.is_empty() {
                break;
            }
            tokio::time::sleep(TAKEOVER_STALE_RECHECK).await;
            let last = round == TAKEOVER_STALE_ROUNDS;
            evicted.merge(router.evict_stale_predecessors(assigned_ip, &mut predecessors_v4, last));
            if let Some(ip6) = assigned_ip_v6 {
                evicted.merge(router.evict_stale_predecessors_v6(ip6, &mut predecessors_v6, last));
            }
            if predecessors_v4.is_empty() && predecessors_v6.is_empty() {
                break;
            }
        }
        if evicted.total() > 0 {
            evicted.publish();
            tracing::debug!(
                closed = evicted.closed,
                silent = evicted.silent,
                "multihop: evicted dead downlink predecessor(s) after sticky-IP takeover"
            );
        }
    });
}

/// Timer task for an armed connection: wake on the next per-machine action
/// timer, drain the expired ones, seal one dummy per machine with the
/// connection's current session (rotating transparently on rekey) and emit it
/// on the reverse direction behind the `0xFF` marker. The receiver's
/// `is_daita_dummy` drops it before it can reach a TUN.
fn spawn_daita_timer(
    daita: &DaitaSink,
    current: SharedCurrentSession,
    reverse_seq: Arc<AtomicU64>,
    conn: Connection,
) -> Option<tokio::task::JoinHandle<()>> {
    let shared = daita.shared()?.clone();
    Some(tokio::spawn(async move {
        loop {
            let next_timer = shared.state.lock().sleep_deadline(Instant::now());
            let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(next_timer));
            tokio::pin!(sleep);
            tokio::select! {
                _ = &mut sleep => {}
                // State changed: re-read next_timer on the next iteration. Do
                // NOT drain expired here, the placeholder timer may not have
                // fired yet.
                () = shared.changed.notified() => continue,
            }
            let fired = shared.state.lock().drain_expired(Instant::now());
            if fired.is_empty() {
                continue;
            }
            let (session, epoch) = current.lock().clone();
            // Dummy plaintext size accounting for HPKE + wire format overhead
            // (~96 B: 12 nonce + 16 AEAD tag + ~68 wire header fields).
            // Capping plaintext below the negotiated Quinn `max_datagram_size`
            // prevents `send_datagram` returning `TooLarge` and silently
            // killing the timer task. On loopback the negotiated max is
            // ~1200 B; in production cross-DC with TUN MTU 1280 the value
            // scales with the path MTU.
            let max_plaintext = conn
                .max_datagram_size()
                .unwrap_or(1200)
                .saturating_sub(96)
                .min(1184);
            for machine in fired {
                let dummy = vec![DAITA_DUMMY_FIRST_BYTE; max_plaintext];
                let seq = reverse_seq.fetch_add(1, Ordering::AcqRel);
                let frame = match session.seal_response_owned(dummy, epoch, seq) {
                    Ok(f) => f,
                    Err(e) => {
                        tracing::trace!(error = %e, "daita dummy seal failed");
                        continue;
                    }
                };
                let bytes = match encode_frame(&frame) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::trace!(error = %e, "daita dummy encode failed");
                        continue;
                    }
                };
                match conn.send_datagram(bytes.into()) {
                    Ok(()) => {}
                    // Transient PMTU dip: skip this dummy, keep the timer
                    // alive (a dead timer silently disables the defense for
                    // the rest of the session).
                    Err(SendDatagramError::TooLarge) => continue,
                    Err(_) => return,
                }
                shared.state.lock().on_dummy_sent(machine, Instant::now());
            }
        }
    }))
}

/// Terminate one multi-hop connection: run the reliable setup phase, then pump
/// datagrams both ways until the connection dies.
///
/// `/v1` (classical HPKE) runs here; a `/v2` setup hands over to
/// [`serve_pq_datagram_pump`], which speaks the X-Wing seal.
///
/// Maybenot event firing matches the doctrine `DaitaEvent` contract:
/// - RX (client -> exit -> TUN): `TunnelRecv` always; `PaddingRecv` if the
///   opened payload is a `0xFF` dummy (filtered before TUN); else `NormalRecv`
///   after a successful `tun.send`.
/// - TX (TUN -> exit -> client): `NormalSent` + `TunnelSent` BEFORE the seal
///   so the framework observes the egress packet timing regardless of QUIC
///   backpressure.
/// - Timer: `PaddingSent { machine } + TunnelSent` after a dummy is actually
///   sealed and queued for transmission.
#[allow(clippy::too_many_arguments)]
async fn serve_terminating_connection<T>(
    conn: Connection,
    privkey: Arc<ClassicalSealKeys>,
    exit_id: ExitId,
    cache: Arc<SessionCache>,
    tun: T,
    daita_pick: DaitaPick,
    ip_allocator: Arc<Mutex<IpAllocator>>,
    ip_allocator_v6: Option<Arc<Mutex<IpAllocatorV6>>>,
    conn_id: ConnId,
    router: Arc<MultihopTunRouter>,
    setup_source: SetupSource,
    allowlist: Option<AllowlistHandle>,
    session_registry: Option<Arc<MultihopSessionRegistry>>,
    drain_rx: Option<watch::Receiver<Option<DrainAdvisory>>>,
    token_admitter: Option<Arc<dyn SessionTokenAdmitter>>,
    wallet_gate: Option<Arc<dyn WalletSessionGate>>,
    route_admitter: Option<route::RouteGate>,
    session_rate: Option<SessionRatePolicy>,
    freshness: binding::SetupFreshness,
    #[cfg(feature = "pq-hpke")] pq: Option<PqSetup>,
) where
    T: PacketDevice + Clone,
{
    const LABEL: &str = "v1";
    let DaitaPick {
        state: daita_state,
        name: daita_machine_name,
        config: daita_config,
    } = daita_pick;
    let daita_offered = daita_state.is_enabled();
    let conn_start = Instant::now();
    let reverse_seq = Arc::new(AtomicU64::new(0));

    // Downlink routing: the single TUN reader keys each packet on its
    // destination address and hands it to the owning connection's bounded
    // channel, so the tx tasks never compete on `tun.recv()`.
    let (down_tx, down_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(DOWNLINK_CHANNEL_BOUND);

    // Reliable setup phase: derive HPKE, allocate the IP, register the route,
    // and reply with the sealed IpAssign over the bidi stream BEFORE any DATA
    // datagram is pumped. A setup failure abandons the connection (the
    // datagram pump never starts). The anti-replay window is session-scoped
    // (held in the SessionCache entry), not local to this connection, so a
    // frame replayed on a fresh connection sharing this HPKE session is
    // rejected.
    let Some(setup) = run_setup(
        setup_source,
        &conn,
        &privkey,
        exit_id,
        &cache,
        &ip_allocator,
        ip_allocator_v6.as_ref(),
        conn_id,
        &router,
        &down_tx,
        &reverse_seq,
        allowlist.as_ref(),
        session_registry.as_ref(),
        token_admitter.as_ref(),
        wallet_gate.as_ref(),
        route_admitter.as_ref(),
        // Offer this connection's own machine: the grant in the IpAssign is
        // the exact spec padding this exit's downlink, so client and exit
        // drive the same defense, one per direction.
        daita_config.as_ref(),
        &freshness,
        #[cfg(feature = "pq-hpke")]
        pq.as_ref(),
    )
    .await
    else {
        return;
    };
    // The pool this exit hands addresses out of, read once here and carried
    // by value into both pumps: the destination gate must cost no lock on
    // the datapath.
    let pool = tunnel_pool(&ip_allocator, ip_allocator_v6.as_ref());

    // When compiled without `pq-hpke`, `SetupOutcome` has only the `V1`
    // variant, so this reads as a single-arm destructure; the `V2` arm exists
    // only under the feature.
    #[allow(clippy::infallible_destructuring_match)]
    let setup = match setup {
        SetupOutcome::V1(s) => s,
        // A `/v2` connection runs the dedicated post-quantum pump (no DAITA
        // cover there yet: a DAITA-enabled exit that also published an ML-KEM
        // key terminates PQ without padding).
        #[cfg(feature = "pq-hpke")]
        SetupOutcome::V2(pq_setup) => {
            if let Some(pq) = pq {
                let rate = session_rate.zip(pq_setup.session_rate_key);
                let drain_rx = drain_rx.filter(|_| pq.drain_signal);
                serve_pq_datagram_pump(
                    conn,
                    exit_id,
                    tun,
                    pq_setup,
                    router,
                    down_tx,
                    down_rx,
                    pq,
                    reverse_seq,
                    rate,
                    pool,
                    drain_rx,
                    PqRouteControl {
                        registry: session_registry,
                        conn_id,
                        token_admitter,
                        route_admitter,
                    },
                )
                .await;
            }
            return;
        }
    };
    // Both pump directions key the same identity but consume independent
    // budgets. `None` (no policy wired, or an identity-less permissive
    // session) keeps the per-packet path a single branch on an empty Option.
    let rate = session_rate.zip(setup.session_rate_key);
    // The exit only drives its machines for a client that negotiated them: an
    // un-negotiated peer cannot use the 0xFF dummies (legacy pumps pay a
    // kernel-rejected TUN write per dummy) and unsolicited cover traffic
    // blinds rx-based liveness watchdogs (2026-07-15 incident).
    let daita = if daita_offered && setup.wants_daita {
        DaitaSink::armed(daita_state)
    } else {
        DaitaSink::off()
    };
    let assigned_ip = setup.assigned_ip;
    let assigned_ip_v6 = setup.assigned_ip_v6;
    // A bound connection's data plane accepts only the keys the client
    // authorized; `None` keeps the historical any-key behaviour for a legacy
    // client, which cannot announce its rekeys.
    let mut accepted = setup
        .bound
        .then(|| binding::AcceptedKeys::seeded(setup.encapsulated_key, setup.epoch, setup.replay));
    let current: SharedCurrentSession = Arc::new(Mutex::new((setup.session, setup.epoch)));

    // Inbound-activity counter bumped by the RX task below; feeds the
    // sticky-IP takeover re-check so a dead predecessor's re-used flows re-pin
    // to this live connection in bounded time.
    let rx_activity = Arc::new(AtomicU64::new(0));
    arm_takeover_recheck(
        &router,
        &down_tx,
        assigned_ip,
        assigned_ip_v6,
        &rx_activity,
        Some(Arc::new(conn.clone())),
    );

    // ADR 36 soft drain signal: park on the exit-wide drain watch and, when
    // the exit is marked for maintenance, seal+emit ExitDraining on this
    // connection, hard-closing at the deadline.
    let drain_task = spawn_drain_emitter(
        drain_rx,
        seal_current_v1(current.clone()),
        reverse_seq.clone(),
        conn.clone(),
    );

    // Downlink control messages the registry and the anchor handler send this
    // connection (anchor acks, route ends), sealed with its current session.
    let (control_tx, control_rx) = tokio::sync::mpsc::channel(route::CONTROL_QUEUE);
    let control_task = route::spawn_control_emitter(
        control_rx,
        seal_current_v1(current.clone()),
        reverse_seq.clone(),
        conn.clone(),
    );
    let anchor = attach_route_control(
        session_registry.as_ref(),
        setup.session_key,
        conn_id,
        control_tx,
        token_admitter,
        route_admitter,
    );

    // Transport path probe (Lever 1a): the unified prod dispatcher terminates
    // clients HERE, so the multihop path needs its own probe spawn for
    // observability parity.
    drop(warrenguard_transport_core::spawn_server_path_probe(
        "exit-mh",
        vec![conn.clone()],
        None,
    ));

    let conn_rx = conn.clone();
    let cache_rx = cache.clone();
    let current_rx = current.clone();
    let router_rx = router.clone();
    let down_tx_rx = down_tx.clone();
    let daita_rx = daita.clone();
    let ack_seal = seal_current_v1(current.clone());
    let ack_seq = reverse_seq.clone();
    let rate_rx = rate.clone();
    let mut tun_writer = TunWriter::new(tun.clone(), LABEL);
    let mut spoof_gate = SpoofGate::new(assigned_ip, assigned_ip_v6, LABEL);
    let mut pool_gate = PoolGate::new(pool, LABEL);
    let relearn = router_rx.relearn_generation(assigned_ip);
    let rx_task = tokio::spawn(async move {
        let mut report = RxReport::new(LABEL);
        let mut flows = FlowNoter::with_relearn(relearn);
        let mut create_budget = ConnCreateBudget::new();
        loop {
            let Ok(datagram) = conn_rx.read_datagram().await else {
                return;
            };
            // Publish from the TOP of the loop, BEFORE counting this
            // datagram. Two reasons: a pump whose every datagram dies at an
            // early gate (decode, exit_id, session) `continue`s and never
            // sees the tail of the loop, which is exactly the shape a
            // black-hole has; and publishing here means every datagram in
            // the published reading is fully classified, so a scrape can
            // never show a received datagram that no reason and no forward
            // accounts for.
            report.maybe_emit(spoof_gate.tally());
            report.datagrams += 1;
            // One lock-free bump per inbound datagram: a live peer keeps this
            // advancing, a dead predecessor freezes it (takeover check).
            rx_activity.fetch_add(1, Ordering::Relaxed);
            let frame = match decode_frame(&datagram) {
                Ok(f) => f,
                Err(_) => {
                    report.decode_errs += 1;
                    continue;
                }
            };
            if frame.exit_id != exit_id {
                report.exit_id_mismatches += 1;
                continue;
            }
            // Before the cache: a key the client did not authorize builds no
            // session and costs no decapsulation.
            if accepted
                .as_ref()
                .is_some_and(|keys| !keys.admits(&frame.encapsulated_key, frame.epoch))
            {
                report.session_errs += 1;
                report.unbound_keys += 1;
                continue;
            }
            let handle = match cache_rx.get_or_insert(
                &frame.encapsulated_key,
                Some(&mut create_budget),
                || privkey.session_for(&frame, exit_id, SystemTime::now()),
            ) {
                Ok(h) => h,
                Err(_) => {
                    report.session_errs += 1;
                    continue;
                }
            };
            // A bound connection checks each key against the window it
            // pinned for it, which outlives the cache entry.
            let replay_windows = match accepted.as_mut() {
                Some(keys) => keys.replay_window(&frame.encapsulated_key, &handle.replay_windows),
                None => &handle.replay_windows,
            };
            let session = handle.session;
            // Capture the Copy scalars used after the open (anti-replay
            // seq/epoch and the epoch slot) before the zero-copy open consumes
            // the frame.
            let (frame_seq, frame_epoch) = (frame.seq, frame.epoch);
            let mut plaintext = match session.open_owned(frame) {
                Ok(p) => p,
                Err(_) => {
                    report.open_errs += 1;
                    continue;
                }
            };
            // Anti-replay: reject a frame whose (epoch, seq) was already
            // accepted, before it can reach the TUN / the open internet. A
            // blind or compromised relay can re-send a captured sealed frame;
            // without this, `ExitSession::open` re-derives the identical
            // per-packet key and the exit would re-inject the inner IP packet.
            // The window is shared across every connection driving this HPKE
            // session (cf. SessionCache), so a replay on a fresh connection is
            // rejected too.
            if replay_windows
                .lock()
                .check_and_record(frame_seq, frame_epoch)
                .is_err()
            {
                report.replays += 1;
                continue;
            }
            {
                let mut current = current_rx.lock();
                if binding::installs_current(accepted.is_some(), current.1, frame_epoch) {
                    *current = (session, frame_epoch);
                }
            }
            // Authenticated: this datagram really is the client's uplink, so
            // from here on failing to reach the TUN is a black-hole and not
            // the noise any public UDP endpoint receives.
            report.opened += 1;
            // TunnelRecv fires for every received frame, real or dummy, then
            // either PaddingRecv (dropped before the TUN) or NormalRecv (after
            // a successful tun.send).
            daita_rx.fire(&[DaitaEvent::TunnelRecv]);
            // The setup round-trip is reliable, so a DATA datagram is
            // normally a real IP packet. Anything else is dropped by design
            // and named by the shared classifier, never left to fall through
            // to a security gate.
            match classify_uplink(&plaintext) {
                UplinkKind::Packet => {}
                UplinkKind::ControlFrame => {
                    report.control_frames += 1;
                    continue;
                }
                UplinkKind::AnchorRequest(frame) => {
                    report.control_frames += 1;
                    anchor.submit(&plaintext, *frame);
                    continue;
                }
                UplinkKind::AnchorRequestPart {
                    request_id,
                    index,
                    count,
                    bytes,
                } => {
                    report.control_frames += 1;
                    anchor.submit_part(request_id, index, count, &bytes);
                    continue;
                }
                UplinkKind::LeaseRefresh(token) => {
                    report.control_frames += 1;
                    anchor.submit_lease_refresh(&plaintext, token);
                    continue;
                }
                UplinkKind::SessionRekey {
                    new_encapsulated_key,
                    new_epoch,
                } => {
                    report.control_frames += 1;
                    binding::note_rekey(
                        accepted.as_mut(),
                        frame_epoch,
                        new_encapsulated_key,
                        new_epoch,
                    );
                    continue;
                }
                UplinkKind::DaitaDummy => {
                    report.dummies += 1;
                    daita_rx.fire(&[DaitaEvent::PaddingRecv]);
                    if accepted.is_some() && plaintext.is_empty() {
                        let current_epoch = current_rx.lock().1;
                        ack_epoch_bootstrap(
                            current_epoch == frame_epoch,
                            &ack_seal,
                            &ack_seq,
                            &conn_rx,
                        );
                    }
                    continue;
                }
            }
            if !spoof_gate.admits(&plaintext) {
                report.maybe_emit(spoof_gate.tally());
                continue;
            }
            // Inner-destination policy: an uplink packet addressed into the
            // exit's own client pool never reaches the TUN, whatever the
            // node's firewall does with it. Placed with the anti-spoof gate
            // and ahead of the flow noter, so a refused packet also never
            // claims a downlink route.
            if !pool_gate.admits(&plaintext) {
                report.pool_drops = pool_gate.drops();
                report.maybe_emit(spoof_gate.tally());
                continue;
            }
            // Per-session uplink budget, enforced only on authenticated
            // real traffic (after the anti-spoof gate; dummies and control
            // frames never reach here). Over budget = drop; the inner
            // transport retransmits and converges on the cap.
            if let Some((policy, key)) = &rate_rx
                && !policy.admits_uplink(key, plaintext.len())
            {
                report.rate_drops += 1;
                report.maybe_emit(spoof_gate.tally());
                continue;
            }
            // Anti-spoof passed: the inner source IP is this connection's
            // allocation, so it is safe to record this flow's downlink owner
            // for the reverse path.
            if flows.is_first_of_flow(&plaintext) {
                router_rx.note_uplink(&plaintext, &down_tx_rx);
            }
            // Cap the MSS any SYN announces to the exit's own downlink budget
            // before it reaches the TUN: see `clamp_uplink_syn`.
            clamp_uplink_syn(&mut plaintext, &conn_rx, MULTIHOP_FRAME_MAX_OVERHEAD);
            match tun_writer.write(&plaintext).await {
                TunWrite::Wrote => {
                    report.to_tun += 1;
                    daita_rx.fire(&[DaitaEvent::NormalRecv]);
                }
                TunWrite::Dropped => report.tun_write_errs += 1,
                TunWrite::Fatal => {
                    report.tun_write_errs += 1;
                    return;
                }
            }
            report.maybe_emit(spoof_gate.tally());
        }
    });

    let conn_tx = conn.clone();
    let tun_tx = tun;
    let mut down_rx_tx = down_rx;
    let current_tx = current.clone();
    let reverse_seq_tx = reverse_seq.clone();
    let daita_tx = daita.clone();
    let rate_tx = rate;
    let tx_task = tokio::spawn(async move {
        let mut report = TxReport::new(LABEL);
        let mut over_budget = crate::datapath::OverBudget::new();
        let mut reflections = ReflectionGate::new();
        let mut pending = std::collections::VecDeque::new();
        let mut too_large = RateLimited::new(5_000);
        loop {
            let packet = match next_sealable(
                &mut down_rx_tx,
                &mut pending,
                &conn_tx,
                &tun_tx,
                MULTIHOP_FRAME_MAX_OVERHEAD,
                &mut over_budget,
                &mut reflections,
                LABEL,
            )
            .await
            {
                ControlFlow::Break(()) => return,
                ControlFlow::Continue(None) => continue,
                ControlFlow::Continue(Some(p)) => p,
            };
            report.from_tun += 1;
            // Per-session downlink budget, before the seal (and before any
            // DAITA uplink-sent event, which must only fire for a packet
            // that actually egresses). Over budget = drop; the origin's
            // transport retransmits and converges on the cap.
            if let Some((policy, key)) = &rate_tx
                && !policy.admits_downlink(key, packet.len())
            {
                report.rate_drops += 1;
                report.maybe_emit(too_large.count(), reflections.sent());
                continue;
            }
            let (session, epoch) = current_tx.lock().clone();
            let seq = reverse_seq_tx.fetch_add(1, Ordering::AcqRel);
            daita_tx.on_real_uplink_sent();
            // Classify while the plaintext is still readable: the sealed frame
            // is opaque to quinn, so the inner ECN/flow key must travel with
            // the datagram.
            let class = DatagramClass::of_inner_ip_packet(&packet);
            let frame = match session.seal_response_owned(packet, epoch, seq) {
                Ok(f) => f,
                Err(_) => {
                    report.seal_errs += 1;
                    continue;
                }
            };
            let bytes = match encode_frame(&frame) {
                Ok(b) => b,
                Err(_) => {
                    report.encode_errs += 1;
                    continue;
                }
            };
            if send_sealed(&conn_tx, bytes, class, &mut too_large, LABEL).is_break() {
                return;
            }
            report.sent += 1;
            report.maybe_emit(too_large.count(), reflections.sent());
        }
    });

    let timer_task = spawn_daita_timer(&daita, current, reverse_seq, conn.clone());

    // On conn close, rx_task returns first (Quinn `read_datagram` errors).
    // Without this abort path the tx_task's channel read and the timer_task's
    // `sleep_until + Notify` would both hang forever, leaking the spawn task
    // and blocking the allocator's `release(conn_id)` in the parent.
    let _ = rx_task.await;
    tx_task.abort();
    // The drain emitter may still be parked on the watch (no drain ever came)
    // or sleeping between re-emits; abort AND join it so a deadline
    // hard-close in flight settles before the pump's own close, keeping the
    // client-visible close code deterministic (WARREN_MH_DRAINING wins).
    for task in [Some(tx_task), timer_task, drain_task, Some(control_task)]
        .into_iter()
        .flatten()
    {
        task.abort();
        let _ = task.await;
    }
    // Drop this connection's downlink route so the single TUN reader stops
    // sending its reply packets to a dead channel (and a sticky reconnect
    // re-registers cleanly). Owner-checked: a same-pubkey takeover may have
    // re-pointed the address at a successor already.
    router.unregister_if_owner(assigned_ip, &down_tx);
    if let Some(ip6) = assigned_ip_v6 {
        router.unregister_v6_if_owner(ip6, &down_tx);
    }
    // Pumps gone: close the QUIC connection so the client's bundle observes
    // the death and redials. Without this, detached observers (the path probe
    // holds a `Connection` clone) keep the session alive and every flow pinned
    // to it blackholes silently.
    conn.close(quinn::VarInt::from_u32(0), b"exit pumps ended");
    // Per-connection DAITA snapshot, logged on close so each multi-hop conn
    // produces one final summary line containing its emission profile +
    // lifetime; ops can aggregate across conns off-line without parsing the
    // in-flight rx/tx reports. The `machine` field mirrors the client-side
    // counterpart (one grep on the label correlates both ends of the path).
    // Read the LIVE state, not the pre-setup pick: a client that never
    // negotiated DAITA closes with `machines_count=0`, not the sampled pool's
    // count.
    // At debug: the lifetime next to the event timestamp is a connection log,
    // which production (filter `info`) must not retain.
    if daita_offered {
        let (metrics, machines_count) = daita.snapshot();
        tracing::debug!(
            machine = %daita_machine_name.as_deref().unwrap_or("<none>"),
            machines_count,
            padding_fired = metrics.padding_fired,
            blocking_begins = metrics.blocking_begins,
            blocking_ends = metrics.blocking_ends,
            conn_secs = conn_start.elapsed().as_secs(),
            "multi-hop connection closed; DAITA per-conn metrics snapshot"
        );
    }
}

/// Post-quantum (`/v2`) datagram pump: the X-Wing counterpart of the RX/TX
/// tasks in [`serve_terminating_connection`]. The setup phase already ran (over
/// the reliable stream, in [`process_setup_frame`]), so this only pumps DATA
/// and rekey datagrams. Anti-spoof, per-flow downlink routing, MTU adaptation
/// and TUN writes go through the same helpers as the classical path; only the
/// seal/open and the establish-from-`pq_ct` cache discipline differ. DAITA
/// cover is not wired on the PQ path yet. The drain emitter runs when the
/// caller passes a `drain_rx`, which it does only for an exit that turned
/// [`ExitTerminateCtx::with_v2_drain_signal`] on.
#[cfg(feature = "pq-hpke")]
#[allow(clippy::too_many_arguments)]
async fn serve_pq_datagram_pump<T>(
    conn: Connection,
    exit_id: ExitId,
    tun: T,
    setup: ConnSetupPq,
    router: Arc<MultihopTunRouter>,
    down_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    down_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    pq: PqSetup,
    // MUST be the same counter `run_setup` sealed the stream reply from,
    // never a fresh one: the client feeds stream replies and datagram
    // downlinks through ONE anti-replay window, so restarting the pump's
    // seqs at 0 re-issues the seq the IpAssign reply already consumed and
    // the session's first downlink datagram is discarded as a replay
    // (surfaced by the strict egress probe as "anti-replay rejection
    // (epoch 0, seq 0)"; ordinary clients just lose one datagram).
    reverse_seq: Arc<AtomicU64>,
    rate: Option<(SessionRatePolicy, SessionRateKey)>,
    pool: TunnelPool,
    drain_rx: Option<watch::Receiver<Option<DrainAdvisory>>>,
    route_control: PqRouteControl,
) where
    T: PacketDevice + Clone,
{
    const LABEL: &str = "v2";
    let assigned_ip = setup.assigned_ip;
    let assigned_ip_v6 = setup.assigned_ip_v6;
    let current: SharedPqCurrentSession = Arc::new(Mutex::new((setup.session, setup.epoch)));
    // Encapsulated key of the session currently in use on this connection, so
    // the keepalive task below can tell the cache which entry to refresh.
    // Seeded from the setup rather than from the first DATA frame: a leg can
    // carry nothing for longer than the cache TTL after its setup, and a DATA
    // frame cannot rebuild the session it would then find evicted.
    // Identity material: never logged, not even a prefix.
    let current_key: Arc<Mutex<EncapsulatedKeyBytes>> =
        Arc::new(Mutex::new(setup.encapsulated_key));
    // See the classical pump.
    let mut accepted = setup
        .bound
        .then(|| binding::AcceptedKeys::seeded(setup.encapsulated_key, setup.epoch, setup.replay));

    // Inbound-activity counter for the sticky-IP takeover re-check (see the
    // classical pump). Registration already happened in `run_setup`; here we
    // attach the counter and arm the re-check for the `/v2` path too.
    let rx_activity = Arc::new(AtomicU64::new(0));
    arm_takeover_recheck(
        &router,
        &down_tx,
        assigned_ip,
        assigned_ip_v6,
        &rx_activity,
        Some(Arc::new(conn.clone())),
    );

    // Same ADR 36 drain signal as the classical pump when the exit enabled
    // it: advisory while the exit drains, drain close at the deadline.
    let drain_task = spawn_drain_emitter(
        drain_rx,
        seal_current_v2(current.clone()),
        reverse_seq.clone(),
        conn.clone(),
    );
    let (control_tx, control_rx) = tokio::sync::mpsc::channel(route::CONTROL_QUEUE);
    let control_task = route::spawn_control_emitter(
        control_rx,
        seal_current_v2(current.clone()),
        reverse_seq.clone(),
        conn.clone(),
    );
    let anchor = attach_route_control(
        route_control.registry.as_ref(),
        setup.session_key,
        route_control.conn_id,
        control_tx,
        route_control.token_admitter,
        route_control.route_admitter,
    );

    drop(warrenguard_transport_core::spawn_server_path_probe(
        "exit-mh-pq",
        vec![conn.clone()],
        None,
    ));

    let conn_rx = conn.clone();
    let current_rx = current.clone();
    let router_rx = router.clone();
    let down_tx_rx = down_tx.clone();
    let pq_rx = pq.clone();
    let current_key_rx = current_key.clone();
    let ack_seal = seal_current_v2(current.clone());
    let ack_seq = reverse_seq.clone();
    let rate_rx = rate.clone();
    let mut tun_writer = TunWriter::new(tun.clone(), LABEL);
    let mut spoof_gate = SpoofGate::new(assigned_ip, assigned_ip_v6, LABEL);
    let mut pool_gate = PoolGate::new(pool, LABEL);
    let relearn = router_rx.relearn_generation(assigned_ip);
    let rx_task = tokio::spawn(async move {
        let mut report = RxReport::new(LABEL);
        let mut flows = FlowNoter::with_relearn(relearn);
        let mut create_budget = ConnCreateBudget::new();
        let mut evicted_log = RateLimited::new(10_000);
        loop {
            let Ok(datagram) = conn_rx.read_datagram().await else {
                return;
            };
            // Same top-of-loop publication as the classical pump, and for
            // the same two reasons.
            report.maybe_emit(spoof_gate.tally());
            report.datagrams += 1;
            rx_activity.fetch_add(1, Ordering::Relaxed);
            let frame = match decode_frame_v2(&datagram) {
                Ok(f) => f,
                Err(_) => {
                    report.decode_errs += 1;
                    continue;
                }
            };
            if frame.exit_id != exit_id {
                report.exit_id_mismatches += 1;
                continue;
            }
            // Before the cache: a key the client did not authorize builds no
            // session and costs no X-Wing decapsulation.
            if accepted
                .as_ref()
                .is_some_and(|keys| !keys.admits(&frame.encapsulated_key, frame.epoch))
            {
                report.session_errs += 1;
                report.unbound_keys += 1;
                continue;
            }
            // A rekey/setup datagram carries `pq_ct`: (re)establish the epoch's
            // session by decapsulating it. A steady-state DATA datagram (empty
            // `pq_ct`) can only LOOK UP an already-established session; a miss
            // is dropped, since it cannot be rebuilt without the ML-KEM
            // ciphertext.
            let handle = if frame.pq_ct.is_empty() {
                match pq_rx.cache.get(&frame.encapsulated_key) {
                    Some(h) => h,
                    None => {
                        report.session_errs += 1;
                        // The frame names the session this connection is
                        // using: the cache dropped it under a live
                        // connection, and nothing the client sends will
                        // rebuild it before its next rekey.
                        if frame.encapsulated_key == *current_key_rx.lock() {
                            report.session_evicted += 1;
                            if evicted_log.hit() {
                                tracing::warn!(
                                    frames = report.session_evicted,
                                    pump = LABEL,
                                    "rx_task: this live connection's session is gone from the \
                                     exit's cache; its frames are dropped until the client \
                                     sends key material again"
                                );
                            }
                        }
                        continue;
                    }
                }
            } else {
                match pq_rx.cache.establish_or_get_by(
                    &frame.encapsulated_key,
                    Some(&mut create_budget),
                    || {
                        seal_keys::pq_session_for(
                            &pq_rx.secret,
                            pq_rx.previous.as_ref(),
                            pq_rx.rotation.as_ref(),
                            &frame,
                            exit_id,
                            SystemTime::now(),
                        )
                    },
                ) {
                    Ok(h) => h,
                    Err(_) => {
                        report.session_errs += 1;
                        continue;
                    }
                }
            };
            // See the classical pump.
            let replay_windows = match accepted.as_mut() {
                Some(keys) => keys.replay_window(&frame.encapsulated_key, &handle.replay_windows),
                None => &handle.replay_windows,
            };
            let session = handle.session;
            let (frame_seq, frame_epoch, frame_key) =
                (frame.seq, frame.epoch, frame.encapsulated_key);
            let mut plaintext = match session.open(&frame) {
                Ok(p) => p,
                Err(_) => {
                    report.open_errs += 1;
                    continue;
                }
            };
            if replay_windows
                .lock()
                .check_and_record(frame_seq, frame_epoch)
                .is_err()
            {
                report.replays += 1;
                continue;
            }
            // Record the key of the session actually in use so the keepalive
            // task can refresh it: an idle gap over the cache TTL would
            // otherwise silently evict a still-connected session (see
            // `PqSessionCache::refresh`). Only once the frame authenticated: a
            // forged one could otherwise point the keepalive elsewhere.
            {
                let mut current = current_rx.lock();
                if binding::installs_current(accepted.is_some(), current.1, frame_epoch) {
                    *current_key_rx.lock() = frame_key;
                    *current = (session, frame_epoch);
                }
            }
            // Authenticated: this datagram really is the client's uplink, so
            // from here on failing to reach the TUN is a black-hole and not
            // the noise any public UDP endpoint receives.
            report.opened += 1;
            // Same shared classifier as the classical pump. Before it, `/v2`
            // had no cover-traffic branch and every DAITA dummy reached the
            // anti-spoof gate, which counted our own defense as an attack.
            match classify_uplink(&plaintext) {
                UplinkKind::Packet => {}
                UplinkKind::ControlFrame => {
                    report.control_frames += 1;
                    continue;
                }
                UplinkKind::AnchorRequest(frame) => {
                    report.control_frames += 1;
                    anchor.submit(&plaintext, *frame);
                    continue;
                }
                UplinkKind::AnchorRequestPart {
                    request_id,
                    index,
                    count,
                    bytes,
                } => {
                    report.control_frames += 1;
                    anchor.submit_part(request_id, index, count, &bytes);
                    continue;
                }
                UplinkKind::LeaseRefresh(token) => {
                    report.control_frames += 1;
                    anchor.submit_lease_refresh(&plaintext, token);
                    continue;
                }
                UplinkKind::SessionRekey {
                    new_encapsulated_key,
                    new_epoch,
                } => {
                    report.control_frames += 1;
                    binding::note_rekey(
                        accepted.as_mut(),
                        frame_epoch,
                        new_encapsulated_key,
                        new_epoch,
                    );
                    continue;
                }
                UplinkKind::DaitaDummy => {
                    report.dummies += 1;
                    if accepted.is_some() && plaintext.is_empty() {
                        let current_epoch = current_rx.lock().1;
                        ack_epoch_bootstrap(
                            current_epoch == frame_epoch,
                            &ack_seal,
                            &ack_seq,
                            &conn_rx,
                        );
                    }
                    continue;
                }
            }
            if !spoof_gate.admits(&plaintext) {
                report.maybe_emit(spoof_gate.tally());
                continue;
            }
            // Inner-destination policy: an uplink packet addressed into the
            // exit's own client pool never reaches the TUN, whatever the
            // node's firewall does with it. Placed with the anti-spoof gate
            // and ahead of the flow noter, so a refused packet also never
            // claims a downlink route.
            if !pool_gate.admits(&plaintext) {
                report.pool_drops = pool_gate.drops();
                report.maybe_emit(spoof_gate.tally());
                continue;
            }
            // Per-session uplink budget: same gate and placement as the
            // classical pump (after anti-spoof, before the TUN).
            if let Some((policy, key)) = &rate_rx
                && !policy.admits_uplink(key, plaintext.len())
            {
                report.rate_drops += 1;
                report.maybe_emit(spoof_gate.tally());
                continue;
            }
            if flows.is_first_of_flow(&plaintext) {
                router_rx.note_uplink(&plaintext, &down_tx_rx);
            }
            // Cap the MSS any SYN announces to the exit's own downlink
            // budget before it reaches the TUN: see `clamp_uplink_syn`.
            clamp_uplink_syn(
                &mut plaintext,
                &conn_rx,
                MULTIHOP_FRAME_V2_DATA_MAX_OVERHEAD,
            );
            match tun_writer.write(&plaintext).await {
                TunWrite::Wrote => report.to_tun += 1,
                TunWrite::Dropped => report.tun_write_errs += 1,
                TunWrite::Fatal => {
                    report.tun_write_errs += 1;
                    return;
                }
            }
            report.maybe_emit(spoof_gate.tally());
        }
    });

    let conn_tx = conn.clone();
    let tun_tx = tun;
    let mut down_rx_tx = down_rx;
    let current_tx = current;
    let reverse_seq_tx = reverse_seq;
    let rate_tx = rate;
    let tx_task = tokio::spawn(async move {
        let mut report = TxReport::new(LABEL);
        let mut over_budget = crate::datapath::OverBudget::new();
        let mut reflections = ReflectionGate::new();
        let mut pending = std::collections::VecDeque::new();
        let mut too_large = RateLimited::new(5_000);
        loop {
            let packet = match next_sealable(
                &mut down_rx_tx,
                &mut pending,
                &conn_tx,
                &tun_tx,
                MULTIHOP_FRAME_V2_DATA_MAX_OVERHEAD,
                &mut over_budget,
                &mut reflections,
                LABEL,
            )
            .await
            {
                ControlFlow::Break(()) => return,
                ControlFlow::Continue(None) => continue,
                ControlFlow::Continue(Some(p)) => p,
            };
            report.from_tun += 1;
            // Per-session downlink budget: same gate and placement as the
            // classical pump (before the seal).
            if let Some((policy, key)) = &rate_tx
                && !policy.admits_downlink(key, packet.len())
            {
                report.rate_drops += 1;
                report.maybe_emit(too_large.count(), reflections.sent());
                continue;
            }
            let (session, epoch) = current_tx.lock().clone();
            let seq = reverse_seq_tx.fetch_add(1, Ordering::AcqRel);
            // Same plaintext-side classification as the v1 tx_task.
            let class = DatagramClass::of_inner_ip_packet(&packet);
            let frame = match session.seal_response(&packet, epoch, seq) {
                Ok(f) => f,
                Err(_) => {
                    report.seal_errs += 1;
                    continue;
                }
            };
            let bytes = match encode_frame_v2(&frame) {
                Ok(b) => b,
                Err(_) => {
                    report.encode_errs += 1;
                    continue;
                }
            };
            if send_sealed(&conn_tx, bytes, class, &mut too_large, LABEL).is_break() {
                return;
            }
            report.sent += 1;
            report.maybe_emit(too_large.count(), reflections.sent());
        }
    });

    // Keep the connection's PQ session warm for as long as the connection is
    // alive, instead of relying on frame traffic: a steady-state DATA frame's
    // empty `pq_ct` cannot rebuild an evicted session, so an idle gap longer
    // than `SESSION_CACHE_TTL` would otherwise silently black-hole every
    // packet on resume (`PqSessionCache::get` misses forever, since the
    // client only re-sends `pq_ct` while an epoch is unacked). Refreshing at
    // half the TTL leaves a safety margin against scheduling jitter.
    let conn_ka = conn.clone();
    let cache_ka = pq.cache.clone();
    let keepalive_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = conn_ka.closed() => break,
                () = tokio::time::sleep(SESSION_CACHE_TTL / 2) => {
                    let key = *current_key.lock();
                    cache_ka.refresh(&key);
                }
            }
        }
    });

    let _ = rx_task.await;
    // Joining the drain emitter before the pump's own close keeps the drain
    // code the one the client sees when the deadline closed the connection.
    for task in [
        Some(tx_task),
        Some(keepalive_task),
        drain_task,
        Some(control_task),
    ]
    .into_iter()
    .flatten()
    {
        task.abort();
        let _ = task.await;
    }
    router.unregister_if_owner(assigned_ip, &down_tx);
    if let Some(ip6) = assigned_ip_v6 {
        router.unregister_v6_if_owner(ip6, &down_tx);
    }
    conn.close(quinn::VarInt::from_u32(0), b"exit pq pumps ended");
}

/// Route admission material the `/v2` pump needs, bundled so the pump's
/// argument list does not grow by four.
#[cfg(feature = "pq-hpke")]
struct PqRouteControl {
    registry: Option<Arc<MultihopSessionRegistry>>,
    conn_id: ConnId,
    token_admitter: Option<Arc<dyn SessionTokenAdmitter>>,
    route_admitter: Option<route::RouteGate>,
}

/// Hook this connection's control emitter to its registry session, and build
/// the handler its rx pump hands anchor requests to.
fn attach_route_control(
    registry: Option<&Arc<MultihopSessionRegistry>>,
    key: Option<SessionKey>,
    conn_id: ConnId,
    control_tx: route::ControlTx,
    token_admitter: Option<Arc<dyn SessionTokenAdmitter>>,
    route_admitter: Option<route::RouteGate>,
) -> route::AnchorContext {
    if let (Some(registry), Some(key)) = (registry, key) {
        registry.attach_control(key, conn_id, control_tx.clone());
    }
    route::AnchorContext {
        registry: registry.cloned(),
        key,
        reply: control_tx,
        token_admitter,
        route: route_admitter,
        parts: parking_lot::Mutex::default(),
    }
}

/// Format the X25519 multihop pubkey as 64 lowercase hex chars on a
/// single line. Mirror of the format expected by the
/// `warren-exit-sign-descriptor` helper bin so an operator can pipe one
/// into the other without manual conversion.
#[must_use]
pub fn format_x25519_pubkey_hex(pub_key: &WarrenKemPublicKey) -> String {
    hex::encode(pubkey_to_bytes(pub_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Held by the test that asserts no replay reached the node-wide
    /// counters and by the tests that replay frames on purpose: the block
    /// is process-wide, so they must not overlap.
    static REPLAY_COUNTER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn the_destination_gate_admits_the_allocator_s_service_prefix() {
        use warrenguard_transport_core::{PoolRefusal, classify_destination};
        let mut alloc =
            IpAllocator::new(Ipv4Addr::new(10, 66, 0, 0), 24, Ipv4Addr::new(10, 66, 0, 1))
                .expect("a valid /24 pool");
        alloc.add_service_prefix_v4(Ipv4Addr::new(100, 64, 0, 0), 26);
        alloc.add_service_prefix_v4(Ipv4Addr::new(10, 66, 0, 192), 26);
        let pool = tunnel_pool(&Arc::new(Mutex::new(alloc)), None);
        let to = |dst: [u8; 4]| {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[10, 66, 0, 9]);
            pkt[16..20].copy_from_slice(&dst);
            pkt
        };
        assert_eq!(
            classify_destination(&to([100, 64, 0, 7]), &pool),
            None,
            "the exit's own resolvers live in the declared service prefix"
        );
        assert_eq!(
            classify_destination(&to([10, 66, 0, 200]), &pool),
            None,
            "every declared prefix reaches the gate, the one inside the pool included"
        );
        assert_eq!(
            classify_destination(&to([169, 254, 169, 254]), &pool),
            Some(PoolRefusal::NonGlobal),
            "the provider's metadata service is never reachable from a tunnel"
        );
    }
    use crate::datapath::tests::ipv4_tcp_full;

    // ---- Downlink over-read backpressure gate ----

    // ---- Multi-queue exit TUN wiring ----

    /// The exit context wires the registry's lease moves into its own pools,
    /// so no deployer can leave a refreshed session keyed on its admission
    /// serial (the registry side of the move is proven in `route`).
    #[tokio::test]
    async fn the_exit_context_moves_a_refreshed_sessions_address_onto_its_new_serial() {
        let (priv_key, _pub) = derive_x25519_keypair(&[3u8; 32]).expect("32-byte ikm");
        let (pool, pool6) = (v4_alloc(), v6_alloc().expect("v6 pool"));
        let registry = MultihopSessionRegistry::new();
        let _ctx = ExitTerminateCtx::new(
            priv_key,
            ExitId::from_bytes([1u8; 16]),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            Arc::clone(&pool),
            Some(Arc::clone(&pool6)),
            None,
        )
        .with_session_registry(Arc::clone(&registry));
        let (admitted, refreshed) = ([0x15; 32], [0x17; 32]);
        let v4 = pool.lock().allocate_for_pubkey(1, admitted).expect("v4");
        let v6 = pool6.lock().allocate_for_pubkey(1, admitted).expect("v6");

        let sink = registry
            .lease_owner_sink
            .get()
            .expect("the context wires the registry's lease moves");
        sink(admitted, refreshed);

        // The session stays live, so only ownership can put a leg of the new
        // serial on its addresses.
        assert_eq!(pool.lock().allocate_for_pubkey(2, refreshed), Some(v4));
        assert_eq!(pool6.lock().allocate_for_pubkey(2, refreshed), Some(v6));
    }

    /// The single-queue default (no extra queues) must be exactly today's
    /// behaviour: one queue, and `pick_uplink_tun` hands out the primary
    /// without ever spinning the round-robin cursor.
    #[tokio::test]
    async fn exit_ctx_defaults_to_a_single_tun_queue() {
        let (priv_key, _pub) = derive_x25519_keypair(&[3u8; 32]).expect("32-byte ikm");
        let ctx = ExitTerminateCtx::new(
            priv_key,
            ExitId::from_bytes([1u8; 16]),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        );
        assert_eq!(
            ctx.tun_queue_count(),
            1,
            "default exit opens exactly one TUN queue"
        );
        for _ in 0..5 {
            let _ = ctx.pick_uplink_tun();
        }
        assert_eq!(
            ctx.next_uplink.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "single-queue pick must short-circuit to the primary, never spinning the cursor"
        );
    }

    #[tokio::test]
    async fn a_classical_exit_accepts_the_classical_seal_only() {
        let (priv_key, _pub) = derive_x25519_keypair(&[4u8; 32]).expect("32-byte ikm");
        let ctx = ExitTerminateCtx::new(
            priv_key,
            ExitId::from_bytes([1u8; 16]),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        );
        assert_eq!(ctx.accepted_seal_suites(), vec![KemSuite::Dhkem]);
    }

    #[cfg(feature = "pq-hpke")]
    #[tokio::test]
    async fn an_exit_with_its_seal_accepts_both_seals_strongest_first_and_none_below_the_floor() {
        let identity = SigningKey::from_bytes(&[5u8; 32]);
        let ikm = derive_x25519_ikm_from_ed25519(&identity);
        let pq_ctx = || {
            let (priv_key, _pub) = derive_x25519_keypair(&ikm).expect("32-byte ikm");
            let (secret, _) = derive_exit_xwing_from_identity(&identity).expect("derives");
            ExitTerminateCtx::new(
                priv_key,
                ExitId::from_bytes([1u8; 16]),
                warrenguard_transport_core::FakeTun::new(),
                None,
                None,
                v4_alloc(),
                None,
                None,
            )
            .with_xwing_secret(Arc::new(secret))
        };
        assert_eq!(
            pq_ctx().accepted_seal_suites(),
            vec![KemSuite::XWing768, KemSuite::Dhkem]
        );
        assert_eq!(
            pq_ctx()
                .with_min_seal_suite(KemSuite::XWing768)
                .accepted_seal_suites(),
            vec![KemSuite::XWing768]
        );
    }

    /// Opting into N queues constructs an N-wide fan-out and round-robins the
    /// per-connection uplink across them (the cursor advances once per pick).
    #[tokio::test]
    async fn exit_ctx_multi_queue_constructs_n_queues_and_round_robins() {
        let (priv_key, _pub) = derive_x25519_keypair(&[4u8; 32]).expect("32-byte ikm");
        let ctx = ExitTerminateCtx::new(
            priv_key,
            ExitId::from_bytes([2u8; 16]),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_extra_tun_queues(vec![
            warrenguard_transport_core::FakeTun::new(),
            warrenguard_transport_core::FakeTun::new(),
        ]);
        assert_eq!(ctx.tun_queue_count(), 3, "primary + 2 extra = 3 queues");
        for _ in 0..3 {
            let _ = ctx.pick_uplink_tun();
        }
        assert_eq!(
            ctx.next_uplink.load(std::sync::atomic::Ordering::Relaxed),
            3,
            "each multi-queue pick advances the round-robin cursor once"
        );
    }

    /// An empty extra-queue list is a no-op: a deployer that resolved
    /// `queues == 1` leaves the single-queue default untouched.
    #[tokio::test]
    async fn exit_ctx_with_empty_extra_queues_stays_single() {
        let (priv_key, _pub) = derive_x25519_keypair(&[5u8; 32]).expect("32-byte ikm");
        let ctx = ExitTerminateCtx::new(
            priv_key,
            ExitId::from_bytes([3u8; 16]),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_extra_tun_queues(vec![]);
        assert_eq!(
            ctx.tun_queue_count(),
            1,
            "empty extra queues keep the single-queue default"
        );
    }

    // ---- DAITA machine selection (per connection, not per process) ----

    /// Different connections of the same exit must run different defenses: that
    /// spread of behaviours is the whole point of sampling a pool rather than
    /// shipping one machine. 200 draws over a 5-entry uniform pool land on a
    /// single name with probability 5 * (1/5)^200, so one distinct name here
    /// means the pick is not happening per connection.
    #[test]
    fn pool_source_varies_the_machine_across_connections() {
        let source = DaitaSource::pool(warrenguard_daita::DaitaPool::default_pool(), None)
            .expect("default pool is non-empty");
        let names: std::collections::HashSet<String> = (0..200)
            .filter_map(|_| source.pick_for_connection().name)
            .collect();
        assert!(
            names.len() >= 2,
            "200 connections to one exit MUST sample more than one curated machine; \
             a single name means the machine is picked per process, not per connection. Got: {names:?}"
        );
    }

    /// `--daita-machine <name>` is an ops lever to hold one family steady while
    /// investigating. It must keep pinning that family even though the pick now
    /// happens per connection.
    #[test]
    fn pinned_pool_source_always_returns_the_pinned_family() {
        let source = DaitaSource::pool(
            warrenguard_daita::DaitaPool::default_pool(),
            Some("tamaraw".to_owned()),
        )
        .expect("tamaraw is a curated entry");
        for _ in 0..20 {
            let pick = source.pick_for_connection();
            assert_eq!(pick.name.as_deref(), Some("tamaraw"));
            assert!(
                pick.state.is_enabled(),
                "a pinned pool entry MUST yield DAITA on"
            );
            assert!(
                pick.config.is_some(),
                "an enabled pick MUST carry the spec to grant a wants_daita client"
            );
        }
    }

    /// An unknown pinned name is an operator typo that would otherwise boot an
    /// exit with DAITA silently off. Fail closed at construction instead.
    #[test]
    fn pool_source_rejects_an_unknown_pinned_machine() {
        assert!(
            DaitaSource::pool(
                warrenguard_daita::DaitaPool::default_pool(),
                Some("does-not-exist".to_owned()),
            )
            .is_none(),
            "an unknown --daita-machine MUST be refused, never silently disable DAITA"
        );
    }

    /// The deterministic path the integration tests rely on: one fixed config,
    /// identical for every connection.
    #[test]
    fn fixed_source_returns_the_same_machine_for_every_connection() {
        let cfg = warrenguard_daita::DaitaPool::default_pool()
            .pick_named_os("tamaraw")
            .expect("curated pool carries tamaraw");
        let source = DaitaSource::fixed(cfg.clone(), Some("tamaraw".to_owned()));
        for _ in 0..5 {
            let pick = source.pick_for_connection();
            assert_eq!(pick.name.as_deref(), Some("tamaraw"));
            assert!(pick.state.is_enabled());
            assert_eq!(
                pick.config.as_ref(),
                Some(&cfg),
                "the advertisable spec MUST be the very config the state runs"
            );
        }
    }

    #[test]
    fn off_source_yields_a_disabled_state() {
        let pick = DaitaSource::Off.pick_for_connection();
        assert!(
            !pick.state.is_enabled(),
            "DAITA off MUST run the plain pump at zero overhead"
        );
        assert!(pick.name.is_none());
        assert!(
            pick.config.is_none(),
            "a disabled pick MUST NOT carry a spec the exit would falsely advertise"
        );
    }

    /// The production dispatcher builds ONE `ExitTerminateCtx` and clones it
    /// into every accepted connection, so the per-connection pick has to live
    /// on the shared ctx itself. This drives the real production type: a ctx
    /// carrying the pool must hand out a fresh machine on each call, which is
    /// exactly what a pre-picked config on the shared ctx could not do.
    #[tokio::test]
    async fn exit_ctx_with_a_pool_picks_a_fresh_machine_for_every_connection() {
        let (priv_key, _pub) = derive_x25519_keypair(&[7u8; 32]).expect("32-byte ikm");
        let ctx = ExitTerminateCtx::new(
            priv_key,
            ExitId::from_bytes([9u8; 16]),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_daita_pool(warrenguard_daita::DaitaPool::default_pool(), None)
        .expect("default pool is non-empty");

        let names: std::collections::HashSet<String> = (0..200)
            .filter_map(|_| ctx.daita_for_connection().name)
            .collect();
        assert!(
            names.len() >= 2,
            "every connection terminated by one exit process MUST get an independently \
             sampled machine; got a single name across 200 connections: {names:?}"
        );
    }

    /// The exit half of a make-before-break across an epoch boundary: once
    /// the live session's lease moved onto the new epoch's serial, an overlap
    /// leading with that serial and naming the session's address is admitted
    /// and joins that address; a fresh start or a join of another address on
    /// the same serial is refused as a second device, and no other serial,
    /// the one the lease left included, reaches the address.
    #[test]
    fn an_overlap_on_the_serial_the_live_lease_moved_onto_joins_its_address_and_no_other_key_does()
    {
        let (admitted, refreshed, stranger) = ([0x15; 32], [0x17; 32], [0x19; 32]);
        let pool = v4_alloc();
        let registry = MultihopSessionRegistry::<FakeConn>::new();
        let sink_pool = Arc::clone(&pool);
        assert!(registry.set_lease_owner_sink(Box::new(move |from, to| {
            sink_pool.lock().transfer_owner(from, to);
        })));
        let owned = pool
            .lock()
            .allocate_for_pubkey_with_intent(1, admitted, SessionIntent::Fresh)
            .expect("the live session's address");
        registry.register_token(WarrenPubkey::from_bytes(admitted), 1, FakeConn::new());
        // A renewal round past the boundary reports the lease stale, and the
        // live session presents a token of the new epoch.
        registry
            .lease_refresh_due(&[admitted], 1)
            .pop()
            .flatten()
            .expect("the live lease");
        assert!(
            matches!(registry.rebind(admitted, refreshed), route::Rebind::Done),
            "the lease moves onto the new serial"
        );

        let join = |addr: Ipv4Addr| Some(addr.octets());
        let elsewhere = Ipv4Addr::new(10, 66, 0, 200);
        assert!(
            !serial_held_by_another_session(Some(&registry), &pool, &refreshed, join(owned)),
            "the overlap names its session's address: it is admitted"
        );
        assert!(
            serial_held_by_another_session(Some(&registry), &pool, &refreshed, Some([0; 4])),
            "a fresh start on the live serial is a second device"
        );
        assert!(
            serial_held_by_another_session(Some(&registry), &pool, &refreshed, join(elsewhere)),
            "so is a join of an address the session does not hold"
        );
        assert_eq!(
            pool.lock()
                .allocate_for_pubkey_with_intent(2, refreshed, SessionIntent::Join(owned)),
            Some(owned),
            "the admitted overlap is placed on its session's address"
        );
        for (conn, key) in [(3, stranger), (4, admitted)] {
            assert_ne!(
                pool.lock()
                    .allocate_for_pubkey_with_intent(conn, key, SessionIntent::Join(owned)),
                Some(owned),
                "a key that does not hold the lease never reaches the address"
            );
        }
    }

    // ---- MultihopSessionRegistry (mid-session revocation teardown) ----

    /// Fake connection that records how many times it was force-closed,
    /// so the registry's bookkeeping can be tested without a live QUIC
    /// handshake. Optionally carries datapath stats to exercise
    /// [`MultihopSessionRegistry::datapath_stats`].
    #[derive(Clone)]
    struct FakeConn {
        closes: Arc<std::sync::atomic::AtomicUsize>,
        stats: Option<ConnDatapathStats>,
        remote: Option<std::net::SocketAddr>,
    }

    impl FakeConn {
        fn new() -> Self {
            Self {
                closes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                stats: None,
                remote: None,
            }
        }
        fn with_stats(stats: ConnDatapathStats) -> Self {
            Self {
                closes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                stats: Some(stats),
                remote: None,
            }
        }
        fn with_remote(addr: &str) -> Self {
            Self {
                closes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                stats: None,
                remote: Some(addr.parse().expect("test socket addr parses")),
            }
        }
        fn closes(&self) -> usize {
            self.closes.load(Ordering::Acquire)
        }
    }

    impl ClosableConn for FakeConn {
        fn close_rejected(&self) {
            self.closes.fetch_add(1, Ordering::AcqRel);
        }
        fn close_lease_expired(&self) {
            self.closes.fetch_add(1, Ordering::AcqRel);
        }
        fn datapath_stats(&self) -> Option<ConnDatapathStats> {
            self.stats
        }
        fn remote_address(&self) -> Option<std::net::SocketAddr> {
            self.remote
        }
    }

    #[test]
    fn snapshot_ipv4_sources_includes_direct_client_and_unmaps_v4_mapped() {
        // A 1-hop client's connection carries its real v4 source; a v4-mapped-v6
        // peer is unmapped to its v4 form. Both must appear in the guard set.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        registry.register(reg_pk(1), 1, FakeConn::with_remote("203.0.113.7:51000"));
        registry.register(
            reg_pk(2),
            2,
            FakeConn::with_remote("[::ffff:198.51.100.9]:41000"),
        );

        let got = registry.snapshot_ipv4_sources_excluding(&std::collections::BTreeSet::new());

        assert_eq!(
            got,
            [
                Ipv4Addr::new(198, 51, 100, 9),
                Ipv4Addr::new(203, 0, 113, 7),
            ]
            .into_iter()
            .collect(),
            "direct client v4 and unmapped v4-mapped-v6 sources must both be in the set"
        );
    }

    #[test]
    fn snapshot_ipv4_sources_excludes_fleet_relay_ips() {
        // The crux: a 2-hop exit-leg's source is a Warren relay's (fleet
        // endpoint) IP. Passing it in `exclude` MUST keep it out of the drop
        // set, else every client behind that relay loses forwarded-port access.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let relay_ip = Ipv4Addr::new(192, 0, 2, 50);
        registry.register(reg_pk(1), 1, FakeConn::with_remote("203.0.113.7:51000")); // direct
        registry.register(reg_pk(2), 2, FakeConn::with_remote("192.0.2.50:44000")); // relay leg

        let exclude: std::collections::BTreeSet<Ipv4Addr> = [relay_ip].into_iter().collect();
        let got = registry.snapshot_ipv4_sources_excluding(&exclude);

        assert_eq!(
            got,
            [Ipv4Addr::new(203, 0, 113, 7)].into_iter().collect(),
            "the relay/fleet endpoint IP must be excluded; only the direct client remains"
        );
    }

    #[test]
    fn snapshot_ipv4_sources_skips_native_v6_and_addressless_conns() {
        // A genuine v6 peer is not representable in the v4-only guard set, and a
        // connection that exposes no address (a fake, or a not-yet-connected
        // handle) contributes nothing. Neither may crash or pollute the set.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        registry.register(reg_pk(1), 1, FakeConn::with_remote("[2001:db8::1]:51000"));
        registry.register(reg_pk(2), 2, FakeConn::new()); // no address

        let got = registry.snapshot_ipv4_sources_excluding(&std::collections::BTreeSet::new());

        assert!(
            got.is_empty(),
            "a native-v6 peer and an addressless conn must yield an empty v4 set, got {got:?}"
        );
    }

    #[test]
    fn datapath_stats_returns_one_entry_per_reporting_conn() {
        // The sampler needs per-connection cumulative counters keyed by
        // stable id; a connection type that reports no stats is skipped.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let pk = reg_pk(1);
        let s0 = ConnDatapathStats {
            bytes_tx: 1000,
            bytes_rx: 500,
            datagrams_tx: 10,
            datagrams_rx: 8,
            lost_packets: 2,
            congestion_events: 1,
            rtt_us: 20_000,
        };
        let s1 = ConnDatapathStats {
            bytes_tx: 300,
            bytes_rx: 200,
            datagrams_tx: 4,
            datagrams_rx: 3,
            lost_packets: 0,
            congestion_events: 0,
            rtt_us: 40_000,
        };
        registry.register(pk, 100, FakeConn::with_stats(s0));
        registry.register(pk, 101, FakeConn::with_stats(s1));
        // A conn without stats must not appear in the aggregate.
        registry.register(reg_pk(2), 200, FakeConn::new());

        let mut stats = registry.datapath_stats();
        stats.sort_by_key(|(id, _)| *id);
        assert_eq!(stats.len(), 2, "only stats-reporting conns are returned");
        assert_eq!(stats[0], (100, s0));
        assert_eq!(stats[1], (101, s1));
    }

    fn reg_pk(seed: u8) -> WarrenPubkey {
        WarrenPubkey::from_bytes([seed; 32])
    }

    /// Records every serial the registry reports as ended, in order.
    fn recording_end_observer(
        registry: &MultihopSessionRegistry<FakeConn>,
    ) -> Arc<Mutex<Vec<[u8; TOKEN_SERIAL_LEN]>>> {
        let ended = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&ended);
        assert!(
            registry.set_token_session_end_observer(Box::new(move |serial| {
                sink.lock().push(serial);
            })),
            "the first observer must be wired"
        );
        ended
    }

    #[test]
    fn live_token_serials_omit_a_departed_serial_the_attribution_snapshot_still_holds() {
        // The attribution map keeps a departed session for the NAT-PMP reclaim
        // window, minutes after it ended. A deployer that renewed a per-serial
        // lease off that map kept every closed serial leased for those minutes,
        // refusing the same serial on any other exit. Only live connections
        // may name a live serial.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let departed = reg_pk(7);
        let staying = reg_pk(8);
        let departed_ip = Ipv4Addr::new(10, 66, 0, 7);
        registry.register_token(departed, 100, FakeConn::new());
        registry.record_assigned_ipv4(departed_ip, departed);
        registry.register_token(staying, 101, FakeConn::new());
        registry.register(reg_pk(9), 102, FakeConn::new());

        registry.unregister_key(SessionKey::TokenSerial(departed), 100);

        assert_eq!(
            registry.snapshot_ipv4_to_pubkey_hex().get(&departed_ip),
            Some(&departed.to_hex()),
            "the NAT-PMP attribution tombstone must survive the session"
        );
        assert_eq!(
            registry.live_token_serials(),
            vec![*staying.as_bytes()],
            "a departed serial and a wallet session are not live token serials"
        );
        assert!(!registry.is_token_serial_live(departed.as_bytes()));
        assert!(registry.is_token_serial_live(staying.as_bytes()));
    }

    #[test]
    fn the_end_observer_hears_a_serial_once_its_last_connection_ends() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let ended = recording_end_observer(&registry);
        let serial = reg_pk(11);
        registry.register_token(serial, 100, FakeConn::new());
        registry.register_token(serial, 101, FakeConn::new());

        registry.unregister_key(SessionKey::TokenSerial(serial), 100);
        assert!(
            ended.lock().is_empty(),
            "one bonded connection leaving does not end the session"
        );

        registry.unregister_key(SessionKey::TokenSerial(serial), 101);
        registry.unregister_key(SessionKey::TokenSerial(serial), 101);
        assert_eq!(
            *ended.lock(),
            vec![*serial.as_bytes()],
            "the last connection ending reports the serial exactly once"
        );
    }

    #[test]
    fn the_end_observer_ignores_wallet_sessions() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let ended = recording_end_observer(&registry);
        let wallet = reg_pk(12);
        registry.register(wallet, 100, FakeConn::new());
        registry.unregister(&wallet, 100);
        let _ = registry.terminate(&wallet);
        assert!(
            ended.lock().is_empty(),
            "a wallet session holds no serial lease to release"
        );
    }

    #[test]
    fn a_second_end_observer_is_refused_and_the_first_kept() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let ended = recording_end_observer(&registry);
        assert!(!registry.set_token_session_end_observer(Box::new(|_| {})));
        let serial = reg_pk(13);
        registry.register_token(serial, 100, FakeConn::new());
        registry.unregister_key(SessionKey::TokenSerial(serial), 100);
        assert_eq!(*ended.lock(), vec![*serial.as_bytes()]);
    }

    #[test]
    fn registry_terminate_closes_all_bonded_conns_of_a_pubkey() {
        // A bonded client registers several connections under one pubkey;
        // a single revocation must close every one of them and report the
        // count.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let pk = reg_pk(1);
        let c0 = FakeConn::new();
        let c1 = FakeConn::new();
        registry.register(pk, 100, c0.clone());
        registry.register(pk, 101, c1.clone());
        assert_eq!(registry.live_client_count(), 1);

        let closed = registry.terminate(&pk);

        assert_eq!(closed, 2, "both bonded conns closed");
        assert_eq!(c0.closes(), 1);
        assert_eq!(c1.closes(), 1);
        assert_eq!(registry.live_client_count(), 0, "entry removed once empty");
    }

    #[test]
    fn registry_terminate_only_touches_the_revoked_pubkey() {
        // A revocation for one pubkey must not close another subscriber's
        // live connection.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let victim = FakeConn::new();
        let bystander = FakeConn::new();
        registry.register(reg_pk(1), 100, victim.clone());
        registry.register(reg_pk(2), 200, bystander.clone());

        let closed = registry.terminate(&reg_pk(1));

        assert_eq!(closed, 1);
        assert_eq!(victim.closes(), 1);
        assert_eq!(bystander.closes(), 0, "other pubkey untouched");
        assert_eq!(registry.live_client_count(), 1);
    }

    #[test]
    fn registry_terminate_unknown_pubkey_is_a_noop() {
        // Idempotency: revoking a pubkey with no live session (already
        // disconnected, or never connected) closes nothing and never
        // panics.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        registry.register(reg_pk(1), 100, FakeConn::new());

        assert_eq!(registry.terminate(&reg_pk(99)), 0);
        assert_eq!(registry.terminate(&reg_pk(1)), 1);
        assert_eq!(
            registry.terminate(&reg_pk(1)),
            0,
            "second terminate is a no-op"
        );
    }

    #[test]
    fn registry_terminate_where_closes_only_the_rejected_pubkeys() {
        // The local expiry sweep: the predicate is the admission verdict the
        // exit re-derives from its own state, so a lapsed subscriber is closed
        // while a still-admitted one keeps its tunnel. This is what makes the
        // teardown independent of the control plane.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let lapsed = FakeConn::new();
        let admitted = FakeConn::new();
        let bonded = FakeConn::new();
        registry.register(reg_pk(1), 100, lapsed.clone());
        registry.register(reg_pk(1), 101, bonded.clone());
        registry.register(reg_pk(2), 200, admitted.clone());

        let closed = registry.terminate_where(|pk| *pk == reg_pk(2));

        assert_eq!(closed, 2, "both bonded conns of the lapsed pubkey close");
        assert_eq!(lapsed.closes(), 1);
        assert_eq!(bonded.closes(), 1);
        assert_eq!(
            admitted.closes(),
            0,
            "a pubkey the predicate still admits must keep tunnelling"
        );
        assert_eq!(registry.live_client_count(), 1);
    }

    #[test]
    fn registry_terminate_where_admitting_everything_is_a_noop() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let conn = FakeConn::new();
        registry.register(reg_pk(1), 100, conn.clone());

        assert_eq!(registry.terminate_where(|_| true), 0);
        assert_eq!(conn.closes(), 0);
        assert_eq!(registry.live_client_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_local_expiry_sweep_closes_a_lapsed_session_without_a_poll() {
        // The sweep, not just the predicate: the timer re-derives the admission
        // verdict from state the exit already holds. The entry here lapsed long
        // ago (`expires_at` = 1), and no control-plane payload is ever applied in
        // this test - exactly the outage the audit describes. Paused time
        // auto-advances to the sweep's own sleep.
        let (allowlist, _rx) = AllowlistHandle::new();
        let lapsed = reg_pk(7);
        allowlist.apply_snapshot(warrenguard_server::AllowlistSnapshot {
            generation: 1,
            pubkeys: std::collections::HashMap::from([(lapsed, 1u64)]),
            fetched_at_unix_secs: warrenguard_config::unix_now(),
        });
        assert!(
            !allowlist.is_allowed_at(&lapsed, warrenguard_config::unix_now()),
            "the sweep test needs an entry that is already past its expiry"
        );

        let registry: Arc<MultihopSessionRegistry<FakeConn>> =
            Arc::new(MultihopSessionRegistry::default());
        let live = FakeConn::new();
        registry.register(lapsed, 100, live.clone());

        spawn_allowlist_expiry_sweep(registry.clone(), allowlist);
        tokio::time::sleep(SESSION_EXPIRY_SWEEP_INTERVAL * 2).await;

        assert_eq!(
            live.closes(),
            1,
            "a session whose allowlist entry lapsed must be closed by the local \
             sweep, with no control-plane poll involved"
        );
        assert_eq!(registry.live_client_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_local_expiry_sweep_keeps_a_pubkey_the_allowlist_still_admits() {
        // The other half of the verdict: the sweep must not close a subscriber
        // whose entry still admits it, or a control-plane outage would tear down
        // every healthy session it is supposed to protect.
        let (allowlist, _rx) = AllowlistHandle::new();
        let admitted = reg_pk(8);
        allowlist.apply_snapshot(warrenguard_server::AllowlistSnapshot {
            generation: 1,
            pubkeys: std::collections::HashMap::from([(
                admitted,
                warrenguard_config::unix_now() + 3_600,
            )]),
            fetched_at_unix_secs: warrenguard_config::unix_now(),
        });

        let registry: Arc<MultihopSessionRegistry<FakeConn>> =
            Arc::new(MultihopSessionRegistry::default());
        let live = FakeConn::new();
        registry.register(admitted, 100, live.clone());

        spawn_allowlist_expiry_sweep(registry.clone(), allowlist);
        tokio::time::sleep(SESSION_EXPIRY_SWEEP_INTERVAL * 3).await;

        assert_eq!(live.closes(), 0, "an admitted subscriber keeps its tunnel");
        assert_eq!(registry.live_client_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_local_expiry_sweep_keeps_an_admitted_v7_token_session() {
        let (allowlist, _rx) = AllowlistHandle::new();
        let registry: Arc<MultihopSessionRegistry<FakeConn>> =
            Arc::new(MultihopSessionRegistry::default());
        let serial = reg_pk(42);
        let live = FakeConn::new();
        registry.register_token(serial, 100, live.clone());

        spawn_allowlist_expiry_sweep(registry.clone(), allowlist);
        tokio::time::sleep(SESSION_EXPIRY_SWEEP_INTERVAL * 2).await;

        assert_eq!(live.closes(), 0);
        assert_eq!(registry.live_client_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_local_expiry_sweep_distinguishes_wallet_and_token_with_equal_bytes() {
        let (allowlist, _rx) = AllowlistHandle::new();
        let registry: Arc<MultihopSessionRegistry<FakeConn>> =
            Arc::new(MultihopSessionRegistry::default());
        let bytes = reg_pk(43);
        let wallet = FakeConn::new();
        let token = FakeConn::new();
        registry.register(bytes, 100, wallet.clone());
        registry.register_token(bytes, 101, token.clone());

        spawn_allowlist_expiry_sweep(registry.clone(), allowlist);
        tokio::time::sleep(SESSION_EXPIRY_SWEEP_INTERVAL * 2).await;

        assert_eq!(wallet.closes(), 1);
        assert_eq!(token.closes(), 0);
        assert_eq!(registry.live_client_count(), 1);
    }

    #[test]
    fn registry_keeps_departed_attribution_until_retention_then_drops_it() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        registry.register(reg_pk(1), 100, FakeConn::new());
        let ip = Ipv4Addr::new(10, 66, 0, 5);
        registry.record_assigned_ipv4(ip, reg_pk(1));

        let t0 = Instant::now();
        assert_eq!(
            registry.snapshot_ipv4_to_pubkey_hex_at(t0).get(&ip),
            Some(&reg_pk(1).to_hex()),
            "a live client's tunnel IPv4 resolves to its account pubkey hex"
        );

        registry.unregister(&reg_pk(1), 100);

        // The orphan lease the client leaves on the old exit lingers until the
        // reaper sweeps it, so the attribution must outlive the session and not
        // flip to `unknown`.
        assert_eq!(
            registry.snapshot_ipv4_to_pubkey_hex_at(t0).get(&ip),
            Some(&reg_pk(1).to_hex()),
            "attribution survives the post-departure dying window"
        );
        assert!(
            registry
                .snapshot_ipv4_to_pubkey_hex_at(
                    t0 + DEPARTED_ATTRIBUTION_RETENTION + Duration::from_secs(1)
                )
                .is_empty(),
            "attribution is dropped once the retention window elapses"
        );
    }

    #[test]
    fn registry_groups_the_addresses_one_account_holds_at_once() {
        // Each live session of one account sits on its own tunnel address, so
        // anything budgeted per address (the port-forward quota) has to be
        // told which addresses answer for one payer. Only addresses leave the
        // registry: the caller never handles the account.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let first = Ipv4Addr::new(10, 66, 0, 5);
        let second = Ipv4Addr::new(10, 66, 0, 6);
        let stranger = Ipv4Addr::new(10, 66, 0, 7);
        registry.register(reg_pk(1), 100, FakeConn::new());
        registry.register(reg_pk(1), 101, FakeConn::new());
        registry.register(reg_pk(2), 200, FakeConn::new());
        registry.record_assigned_ipv4(first, reg_pk(1));
        registry.record_assigned_ipv4(second, reg_pk(1));
        registry.record_assigned_ipv4(stranger, reg_pk(2));

        let mut group = registry.addresses_sharing_owner(first);
        group.sort();
        assert_eq!(
            group,
            vec![first, second],
            "both sessions of one account must share one budget"
        );
        assert_eq!(
            registry.addresses_sharing_owner(stranger),
            vec![stranger],
            "another account keeps its own budget"
        );
    }

    #[test]
    fn registry_groups_an_unknown_address_with_itself_only() {
        // A NAT-PMP request can arrive from an address the registry never
        // recorded (single-hop path, or a race with setup). Answering with an
        // empty group would erase the requester's own held ports from the
        // count and hand it a fresh budget.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let unknown = Ipv4Addr::new(10, 66, 0, 9);
        assert_eq!(registry.addresses_sharing_owner(unknown), vec![unknown]);
    }

    /// The allocator reads this grouping to decide whether a pinned port
    /// belongs to the tenant asking for it, and the refusal it lifts outlasts
    /// the reaper: releasing the orphan lease arms a `NATPMP_PORT_COOLDOWN_SECS`
    /// cooldown on that port which only the grouping can bypass. A retention
    /// that expires first leaves the payer refused for the rest of the
    /// cooldown, which is the reconnect this whole path exists to serve (a
    /// laptop that slept, a long outage, a slow redial).
    #[test]
    fn registry_group_outlives_the_port_cooldown_it_gates() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let departed = Ipv4Addr::new(10, 66, 0, 5);
        let reconnected = Ipv4Addr::new(10, 66, 0, 6);
        registry.register(reg_pk(1), 100, FakeConn::new());
        registry.record_assigned_ipv4(departed, reg_pk(1));
        registry.unregister(&reg_pk(1), 100);
        let departure = Instant::now();

        registry.register(reg_pk(1), 101, FakeConn::new());
        registry.record_assigned_ipv4(reconnected, reg_pk(1));

        let after_cooldown = departure
            + Duration::from_secs(
                ORPHAN_LEASE_RECLAIM_WORST_CASE_SECS
                    + warrenguard_config::NATPMP_PORT_COOLDOWN_SECS,
            );
        let mut group = registry.addresses_sharing_owner_at(reconnected, after_cooldown);
        group.sort();
        assert_eq!(
            group,
            vec![departed, reconnected],
            "the payer must still reach its own pinned port for the whole cooldown"
        );
    }

    /// The grouping is what the map is swept by on the NAT-PMP path, so a
    /// deployer that never opens the admin view still cannot grow it without
    /// end: past the retention a departed address is gone from the group.
    #[test]
    fn registry_group_drops_a_departed_address_once_its_retention_elapses() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let departed = Ipv4Addr::new(10, 66, 0, 5);
        let reconnected = Ipv4Addr::new(10, 66, 0, 6);
        registry.register(reg_pk(1), 100, FakeConn::new());
        registry.record_assigned_ipv4(departed, reg_pk(1));
        registry.unregister(&reg_pk(1), 100);
        let departure = Instant::now();
        registry.register(reg_pk(1), 101, FakeConn::new());
        registry.record_assigned_ipv4(reconnected, reg_pk(1));

        let expired = departure + DEPARTED_ATTRIBUTION_RETENTION + Duration::from_secs(1);

        assert_eq!(
            registry.addresses_sharing_owner_at(reconnected, expired),
            vec![reconnected],
            "the tombstone must be swept by the path that reads the group"
        );
    }

    #[test]
    fn registry_group_keeps_a_departed_address_until_its_lease_can_be_reaped() {
        // A departed session's ports survive until the reaper sweeps them, so
        // they still occupy the account's budget. Dropping the address from
        // the group at departure would let a client churn sessions to grant
        // itself a fresh budget every time.
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let live = Ipv4Addr::new(10, 66, 0, 5);
        let departed = Ipv4Addr::new(10, 66, 0, 6);
        registry.register(reg_pk(1), 100, FakeConn::new());
        registry.register(reg_pk(1), 101, FakeConn::new());
        registry.record_assigned_ipv4(live, reg_pk(1));
        registry.record_assigned_ipv4(departed, reg_pk(1));
        registry.unregister(&reg_pk(1), 101);

        let mut group = registry.addresses_sharing_owner(live);
        group.sort();
        assert_eq!(group, vec![live, departed]);
    }

    #[test]
    fn registry_reconnect_revives_departed_attribution() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        let ip = Ipv4Addr::new(10, 66, 0, 5);
        registry.register(reg_pk(1), 100, FakeConn::new());
        registry.record_assigned_ipv4(ip, reg_pk(1));
        registry.unregister(&reg_pk(1), 100);

        registry.register(reg_pk(1), 101, FakeConn::new());
        registry.record_assigned_ipv4(ip, reg_pk(1));

        assert_eq!(
            registry
                .snapshot_ipv4_to_pubkey_hex_at(
                    Instant::now() + DEPARTED_ATTRIBUTION_RETENTION + Duration::from_secs(5)
                )
                .get(&ip),
            Some(&reg_pk(1).to_hex()),
            "a reconnect on the same IP clears the tombstone and keeps the client named"
        );
    }

    #[test]
    fn registry_terminate_clears_the_ipv4_attribution() {
        let registry: MultihopSessionRegistry<FakeConn> = MultihopSessionRegistry::default();
        registry.register(reg_pk(1), 100, FakeConn::new());
        registry.record_assigned_ipv4(Ipv4Addr::new(10, 66, 0, 9), reg_pk(1));

        let _ = registry.terminate(&reg_pk(1));

        assert!(
            registry.snapshot_ipv4_to_pubkey_hex().is_empty(),
            "a revoked/terminated client's attribution must be cleared"
        );
    }

    #[test]
    fn session_guard_unregisters_one_conn_without_closing_siblings() {
        // The RAII guard removes exactly its own connection on drop; a
        // bonded sibling stays live and is NOT force-closed (a clean
        // disconnect is not a revocation).
        let registry: Arc<MultihopSessionRegistry<FakeConn>> =
            Arc::new(MultihopSessionRegistry::default());
        let a = FakeConn::new();
        let b = FakeConn::new();
        registry.register(reg_pk(1), 100, a.clone());
        registry.register(reg_pk(1), 101, b.clone());

        // The real SessionGuard cannot be built here (it is hardcoded to
        // the Connection-typed registry), so exercise the `unregister` its
        // Drop calls. The e2e test covers the guard's Drop end-to-end.
        registry.unregister(&reg_pk(1), 100);

        assert_eq!(a.closes(), 0, "unregister must not close the conn");
        assert_eq!(b.closes(), 0);
        assert_eq!(
            registry.live_client_count(),
            1,
            "sibling keeps the entry alive"
        );

        let closed = registry.terminate(&reg_pk(1));
        assert_eq!(closed, 1, "only the still-registered sibling remains");
        assert_eq!(b.closes(), 1);
    }

    /// Build a fresh `ExitSession` whose `encapsulated_key` matches
    /// `wanted_encap` if possible (otherwise just produces a valid
    /// session at whatever encap key OsRng landed on). Used by the
    /// SessionCache tests to populate entries without dragging in
    /// rand_chacha as a test dep.
    fn build_session_for_cache_test() -> Result<ExitSession, warrenguard_multihop::MultihopError> {
        let (priv_k, pub_k) =
            warrenguard_multihop::test_support::derive_exit_keypair(&[0x33u8; 32]);
        let exit_id = warrenguard_multihop::ExitId::from_bytes([0xCC; 16]);
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let client = warrenguard_multihop::ClientSession::new(&pub_k, exit_id, &mut rng)
            .expect("client session setup");
        warrenguard_multihop::ExitSession::new(&priv_k, &client.encapsulated_key(), exit_id)
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn pq_session_cache_establishes_from_setup_then_serves_data_lookups() {
        let (secret, public) = warrenguard_multihop::XWingRecipientSecretKey::derive_deterministic(
            &[7u8; 32],
            &[9u8; 32],
            &[11u8; 32],
        );
        let exit_id = ExitId::from_bytes([0x3c; 16]);
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let client = warrenguard_multihop::PqClientSession::new(&public, exit_id, &mut rng)
            .expect("client session setup");
        let ek = client.encapsulated_key();
        let cache = PqSessionCache::new();

        // A DATA-frame lookup before any setup MISSES: a PQ session cannot be
        // rebuilt without the setup frame's ML-KEM ciphertext.
        assert!(cache.get(&ek).is_none(), "no session before setup");

        // A setup frame (pq_ct present) establishes the session.
        let h1 = cache
            .establish_or_get(&ek, client.pq_ct(), exit_id, &secret, None)
            .expect("establish from setup");
        assert_eq!(cache.entry_count(), 1);

        // A steady-state DATA lookup now hits and shares the same anti-replay
        // window (so a replay accepted on one connection is rejected on all).
        let h2 = cache.get(&ek).expect("data lookup hits after setup");
        assert!(Arc::ptr_eq(&h1.replay_windows, &h2.replay_windows));

        // The established exit session opens a frame the client sealed to it.
        let frame = client.seal(b"pq data", 0, 1).expect("client seals data");
        assert_eq!(h2.session.open(&frame).expect("exit opens"), b"pq data");
    }

    #[cfg(feature = "pq-hpke")]
    fn establish_pq_session_for_cache_test(
        exit_id: ExitId,
    ) -> (
        EncapsulatedKeyBytes,
        warrenguard_multihop::XWingRecipientSecretKey,
        warrenguard_multihop::PqClientSession,
    ) {
        let (secret, public) = warrenguard_multihop::XWingRecipientSecretKey::derive_deterministic(
            &[7u8; 32],
            &[9u8; 32],
            &[11u8; 32],
        );
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let client = warrenguard_multihop::PqClientSession::new(&public, exit_id, &mut rng)
            .expect("client session setup");
        let ek = client.encapsulated_key();
        (ek, secret, client)
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn refresh_keeps_a_pq_session_past_the_ttl() {
        // 20 ms touches against a 40 ms TTL, on an injected clock: a loaded
        // runner stretching a real sleep past the TTL decides nothing.
        let ttl = Duration::from_millis(40);
        let touch = Duration::from_millis(20);
        let exit_id = ExitId::from_bytes([0x3d; 16]);
        let t0 = Instant::now();

        // WITH refresh: touched inside every TTL window, must survive past
        // a total elapsed time greater than the TTL. This is the fix: the
        // pump keepalive calls `refresh` so a live `/v2` connection's
        // session cannot be evicted by an idle gap over the TTL.
        let (ek, secret, client) = establish_pq_session_for_cache_test(exit_id);
        let refreshed_cache = PqSessionCache::with_ttl(ttl);
        refreshed_cache
            .establish_or_get_at(&ek, client.pq_ct(), exit_id, &secret, None, t0)
            .expect("establish");
        for step in 1..=4 {
            assert!(
                refreshed_cache.refresh_at(&ek, t0 + touch * step),
                "refresh must find the just-established entry"
            );
        }
        assert!(
            refreshed_cache.get_at(&ek, t0 + touch * 4).is_some(),
            "a session refreshed inside every TTL window must survive past the TTL"
        );

        // WITHOUT refresh, same TTL and total idle time: the entry must
        // still be evicted. This is the regression the fix prevents for a
        // live connection, and proves it does not weaken the TTL for a
        // genuinely idle/disconnected one.
        let idle_cache = PqSessionCache::with_ttl(ttl);
        idle_cache
            .establish_or_get_at(&ek, client.pq_ct(), exit_id, &secret, None, t0)
            .expect("establish");
        assert!(
            idle_cache.get_at(&ek, t0 + touch * 4).is_none(),
            "an un-refreshed session must still be evicted after the TTL"
        );
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn refresh_returns_false_for_an_absent_key() {
        let cache = PqSessionCache::new();
        let ek: EncapsulatedKeyBytes = [0x44; 32];
        assert!(
            !cache.refresh(&ek),
            "refresh on a never-established key must report absent"
        );
        assert_eq!(cache.entry_count(), 0, "refresh must not create an entry");
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn refresh_does_not_consume_the_create_budget() {
        let cache = PqSessionCache::new();
        let absent: EncapsulatedKeyBytes = [0x55; 32];
        for _ in 0..10 {
            assert!(!cache.refresh(&absent));
        }
        assert_eq!(
            cache.entry_count(),
            0,
            "repeated refreshes on an absent key must never insert an entry"
        );

        let exit_id = ExitId::from_bytes([0x3e; 16]);
        let (ek, secret, client) = establish_pq_session_for_cache_test(exit_id);
        assert!(
            cache
                .establish_or_get(&ek, client.pq_ct(), exit_id, &secret, None)
                .is_ok(),
            "establish must still succeed: refresh on an absent key must not drain the create budget"
        );
    }

    #[test]
    fn session_cache_evicts_entries_after_ttl() {
        // ARRANGE: cache with a 50 ms TTL so the test runs fast.
        let cache = SessionCache::with_ttl(Duration::from_millis(50));
        let encap_a: EncapsulatedKeyBytes = [0x01; 32];
        let encap_b: EncapsulatedKeyBytes = [0x02; 32];

        // ACT: insert two distinct entries (the session value itself
        // is irrelevant for the eviction check; the cache keys on
        // encap bytes).
        cache
            .get_or_insert(&encap_a, None, build_session_for_cache_test)
            .expect("insert A");
        cache
            .get_or_insert(&encap_b, None, build_session_for_cache_test)
            .expect("insert B");
        assert_eq!(cache.entry_count(), 2, "both entries should be present");

        std::thread::sleep(Duration::from_millis(80));

        // A fresh lookup triggers the lazy sweep and inserts a new C
        // entry. A and B should be evicted as expired.
        let encap_c: EncapsulatedKeyBytes = [0x03; 32];
        cache
            .get_or_insert(&encap_c, None, build_session_for_cache_test)
            .expect("insert C");

        // ASSERT: only C remains.
        assert_eq!(
            cache.entry_count(),
            1,
            "expired entries A and B must be reclaimed by the lazy sweep"
        );
    }

    #[test]
    fn session_cache_hit_refreshes_last_seen_at() {
        // ARRANGE: short TTL, one entry installed, on an injected clock.
        let cache = SessionCache::with_ttl(Duration::from_millis(40));
        let encap: EncapsulatedKeyBytes = [0x11; 32];
        let t0 = Instant::now();
        let first = cache
            .get_or_insert_at(&encap, None, build_session_for_cache_test, t0)
            .expect("initial insert");

        // ACT: touch the entry every 20 ms for 120 ms total. Each touch
        // resets last_seen_at, so the entry must survive.
        let mut last = None;
        for step in 1..=6 {
            last = Some(
                cache
                    .get_or_insert_at(
                        &encap,
                        None,
                        build_session_for_cache_test,
                        t0 + Duration::from_millis(20) * step,
                    )
                    .expect("refresh"),
            );
        }

        // ASSERT: still the first session, never rebuilt, so its replay
        // window carried across.
        let last = last.expect("six touches");
        assert!(
            Arc::ptr_eq(&first.session, &last.session),
            "a touched entry must not be evicted while traffic keeps flowing"
        );
    }

    /// Every datagram of every connection looks a session up under the
    /// exit-wide cache lock, and a flood of junk `encapsulated_key`s can fill
    /// the map up to the create budget. A lookup between two sweeps must not
    /// walk the map: an entry that expired since the last sweep stays in
    /// place (unserved) until the next one, one TTL later.
    #[test]
    fn session_cache_lookups_between_sweeps_do_not_walk_the_map() {
        let ttl = Duration::from_secs(5);
        let cache = SessionCache::with_ttl(ttl);
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let (d, e, f): (
            EncapsulatedKeyBytes,
            EncapsulatedKeyBytes,
            EncapsulatedKeyBytes,
        ) = ([0x0d; 32], [0x0e; 32], [0x0f; 32]);

        cache
            .get_or_insert_at(&d, None, build_session_for_cache_test, at(0))
            .expect("insert D");
        cache
            .get_or_insert_at(&e, None, build_session_for_cache_test, at(3))
            .expect("insert E");
        // A TTL after the first sweep: this lookup sweeps, dropping D (6 s
        // idle) and keeping E (3 s idle).
        cache
            .get_or_insert_at(&f, None, build_session_for_cache_test, at(6))
            .expect("insert F");
        assert_eq!(cache.entry_count(), 2, "D swept, E and F kept");

        // E expires at 8 s; the next sweep is due at 11 s.
        cache
            .get_or_insert_at(&f, None, build_session_for_cache_test, at(9))
            .expect("hit F");
        assert_eq!(
            cache.entry_count(),
            2,
            "a lookup between sweeps must not walk the map"
        );
    }

    #[test]
    fn session_cache_rebuilds_an_expired_session_the_sweep_has_not_reclaimed_yet() {
        let ttl = Duration::from_secs(5);
        let cache = SessionCache::with_ttl(ttl);
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let (d, e): (EncapsulatedKeyBytes, EncapsulatedKeyBytes) = ([0x1d; 32], [0x1e; 32]);

        cache
            .get_or_insert_at(&d, None, build_session_for_cache_test, at(0))
            .expect("insert D");
        let first = cache
            .get_or_insert_at(&e, None, build_session_for_cache_test, at(3))
            .expect("insert E");
        cache
            .get_or_insert_at(&d, None, build_session_for_cache_test, at(6))
            .expect("rebuild D, sweeping");

        // E expired at 8 s and the next sweep is not due before 11 s.
        let builds = std::cell::Cell::new(0u32);
        let again = cache
            .get_or_insert_at(
                &e,
                None,
                || {
                    builds.set(builds.get() + 1);
                    build_session_for_cache_test()
                },
                at(9),
            )
            .expect("rebuild E");
        assert_eq!(builds.get(), 1, "an expired entry is never served");
        assert!(
            !Arc::ptr_eq(&first.replay_windows, &again.replay_windows),
            "the rebuilt session starts a fresh replay window"
        );
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn pq_session_cache_lookups_between_sweeps_do_not_walk_or_serve_expired_sessions() {
        let ttl = Duration::from_secs(5);
        let cache = PqSessionCache::with_ttl(ttl);
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let exit_id = ExitId::from_bytes([0x3f; 16]);
        let (x, x_secret, x_client) = establish_pq_session_for_cache_test(exit_id);
        let (k, k_secret, k_client) = establish_pq_session_for_cache_test(exit_id);

        cache
            .establish_or_get_at(&x, x_client.pq_ct(), exit_id, &x_secret, None, at(0))
            .expect("establish X");
        cache
            .establish_or_get_at(&k, k_client.pq_ct(), exit_id, &k_secret, None, at(1))
            .expect("establish K");
        // Sweeps at 6 s: X (6 s idle) goes, K (5 s idle) goes too.
        assert!(cache.get_at(&k, at(6)).is_none());
        cache
            .establish_or_get_at(&k, k_client.pq_ct(), exit_id, &k_secret, None, at(7))
            .expect("re-establish K");
        cache
            .establish_or_get_at(&x, x_client.pq_ct(), exit_id, &x_secret, None, at(8))
            .expect("re-establish X");

        // K expired at 12 s, the next sweep is due at 11 s: sweep at 11 s
        // first (K 4 s idle, kept), then look up at 13 s (no sweep due).
        assert!(cache.refresh_at(&x, at(11)), "X is live");
        assert!(
            cache.refresh_at(&x, at(13)),
            "X refreshed at 11 s is still live"
        );
        assert_eq!(
            cache.entry_count(),
            2,
            "a lookup between sweeps must not walk the map"
        );
        assert!(
            cache.get_at(&k, at(13)).is_none(),
            "K expired at 12 s and must not be served"
        );
        assert!(
            !cache.refresh_at(&k, at(13)),
            "an expired entry is not revived"
        );
    }

    #[test]
    fn derive_x25519_ikm_from_ed25519_is_deterministic() {
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let a = derive_x25519_ikm_from_ed25519(&key);
        let b = derive_x25519_ikm_from_ed25519(&key);
        assert_eq!(a, b);
        assert_ne!(
            a, [0u8; 32],
            "HKDF output must not be all zero (would indicate a no-op)"
        );
    }

    #[test]
    fn derive_x25519_ikm_from_ed25519_differs_per_input_key() {
        let a = derive_x25519_ikm_from_ed25519(&SigningKey::from_bytes(&[0x01; 32]));
        let b = derive_x25519_ikm_from_ed25519(&SigningKey::from_bytes(&[0x02; 32]));
        assert_ne!(a, b);
    }

    #[test]
    fn derive_x25519_keypair_rejects_short_ikm() {
        // `WarrenKemPrivateKey` does not derive `Debug` (intentional:
        // hpke's `PrivateKey` opts out so secret bytes never land in
        // panic messages or log lines). That rules out `expect_err`,
        // which requires `Debug` on the `Ok` variant; use an explicit
        // match instead.
        match derive_x25519_keypair(&[0u8; 4]) {
            Err(MultihopExitError::IkmTooShort { got }) => assert_eq!(got, 4),
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("short IKM must be rejected"),
        }
    }

    #[test]
    fn derive_x25519_keypair_is_deterministic_under_a_fixed_ikm() {
        let ikm = [0x77u8; 32];
        let (pub_a, pub_b) = match (derive_x25519_keypair(&ikm), derive_x25519_keypair(&ikm)) {
            (Ok((_, a)), Ok((_, b))) => (a, b),
            _ => panic!("derive_x25519_keypair must succeed on a 32-byte IKM"),
        };
        assert_eq!(
            pubkey_to_bytes(&pub_a),
            pubkey_to_bytes(&pub_b),
            "the same IKM must produce the same X25519 pubkey; otherwise the exit's published \
             multihop pubkey would rotate at every process restart and the operational signature \
             would silently break"
        );
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn exit_xwing_derivation_is_identity_bound_and_matches_published_x25519() {
        let signing = SigningKey::from_bytes(&[0x42; 32]);
        // Deterministic: the same identity publishes the same ML-KEM key on every boot.
        let (secret, ek1) = derive_exit_xwing_from_identity(&signing).expect("derive");
        let (_secret2, ek2) = derive_exit_xwing_from_identity(&signing).expect("derive again");
        assert_eq!(ek1, ek2, "same identity must publish the same ML-KEM key");
        assert_eq!(
            ek1.len(),
            1184,
            "ML-KEM-768 encapsulation key is 1184 bytes"
        );

        // The X-Wing pk_X MUST equal the exit's published multihop X25519 pubkey:
        // a client seals to the descriptor key and the exit decapsulates with this
        // secret, so a mismatch would bind different pk_X and the two hybrid secrets
        // would never agree.
        let x25519_ikm = derive_x25519_ikm_from_ed25519(&signing);
        let (_priv, x_pub) = derive_x25519_keypair(&x25519_ikm).expect("x25519 keypair");
        assert_eq!(
            secret.x25519_pubkey(),
            pubkey_to_bytes(&x_pub),
            "X-Wing pk_X must equal the exit's published multihop X25519 pubkey"
        );

        // A distinct identity derives a distinct ML-KEM key.
        let other = SigningKey::from_bytes(&[0x43; 32]);
        let (_s3, ek3) = derive_exit_xwing_from_identity(&other).expect("derive other");
        assert_ne!(
            ek1, ek3,
            "distinct identities must publish distinct ML-KEM keys"
        );
    }

    #[test]
    fn format_x25519_pubkey_hex_emits_64_lowercase_chars() {
        let pub_key = match derive_x25519_keypair(&[0x5Au8; 32]) {
            Ok((_, pk)) => pk,
            Err(e) => panic!("derive failed: {e:?}"),
        };
        let hex_str = format_x25519_pubkey_hex(&pub_key);
        assert_eq!(hex_str.len(), 64);
        assert!(
            hex_str
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "expected lowercase hex, got {hex_str}"
        );
    }

    #[test]
    fn session_cache_shares_one_replay_window_across_lookups() {
        // The cross-connection replay defense: two separate `get_or_insert`
        // calls for the SAME encapsulated_key (simulating two QUIC
        // connections sharing one HPKE session) must hand back the SAME
        // anti-replay window, so a seq recorded via the first lookup is
        // rejected via the second.
        let cache = SessionCache::new();
        let encap: EncapsulatedKeyBytes = [0x21; 32];

        // "Connection 1" records (epoch=0, seq=7).
        let h1 = cache
            .get_or_insert(&encap, None, build_session_for_cache_test)
            .expect("first lookup builds the session");
        assert!(
            h1.replay_windows.lock().check_and_record(7, 0).is_ok(),
            "the first occurrence of (epoch=0, seq=7) is accepted"
        );

        // "Connection 2" (fresh lookup, cache hit) replays the same seq.
        let h2 = cache
            .get_or_insert(&encap, None, build_session_for_cache_test)
            .expect("second lookup hits the cache");
        assert!(
            h2.replay_windows.lock().check_and_record(7, 0).is_err(),
            "a replay of (epoch=0, seq=7) on a second connection sharing the \
             session must be rejected by the shared window"
        );
    }

    #[test]
    fn session_cache_distinct_keys_have_independent_replay_windows() {
        // A different encapsulated_key is a different HPKE session and
        // must get its own window: the same seq under another key is NOT
        // a replay.
        let cache = SessionCache::new();
        let encap_a: EncapsulatedKeyBytes = [0x31; 32];
        let encap_b: EncapsulatedKeyBytes = [0x32; 32];

        let ha = cache
            .get_or_insert(&encap_a, None, build_session_for_cache_test)
            .expect("insert A");
        assert!(ha.replay_windows.lock().check_and_record(3, 0).is_ok());

        let hb = cache
            .get_or_insert(&encap_b, None, build_session_for_cache_test)
            .expect("insert B");
        assert!(
            hb.replay_windows.lock().check_and_record(3, 0).is_ok(),
            "the same seq under a different encapsulated_key is a distinct \
             session, not a replay"
        );
    }

    /// A distinct key per call, as a client rotating `encapsulated_key` on
    /// every datagram sends.
    fn sprayed_key(n: u32) -> EncapsulatedKeyBytes {
        let mut key = [0x6B; 32];
        key[..4].copy_from_slice(&n.to_be_bytes());
        key
    }

    #[test]
    fn one_connection_spraying_new_keys_leaves_the_exit_budget_to_the_others() {
        let cache = SessionCache::new();
        let now = Instant::now();
        let mut sprayer = ConnCreateBudget::new();
        let built = (0..10_000)
            .filter(|&n| {
                cache
                    .get_or_insert_at(
                        &sprayed_key(n),
                        Some(&mut sprayer),
                        build_session_for_cache_test,
                        now,
                    )
                    .is_ok()
            })
            .count();
        assert!(
            built <= CONN_SESSION_CREATE_BURST as usize,
            "one connection builds no more than its own share, built {built}"
        );

        assert!(
            cache
                .get_or_insert_at(&[0x5E; 32], None, build_session_for_cache_test, now)
                .is_ok(),
            "a new client's setup still finds the exit-wide budget"
        );
        let mut other = ConnCreateBudget::new();
        assert!(
            cache
                .get_or_insert_at(
                    &[0x5F; 32],
                    Some(&mut other),
                    build_session_for_cache_test,
                    now
                )
                .is_ok(),
            "another connection's rekey still finds its own share"
        );
    }

    #[test]
    fn a_connection_past_its_share_builds_again_once_its_budget_refills() {
        let cache = SessionCache::new();
        let mut conn = ConnCreateBudget::new();
        // Read after the budget is made, so `now` is not before its refill clock.
        let now = Instant::now();
        let mut n = 0;
        while cache
            .get_or_insert_at(
                &sprayed_key(n),
                Some(&mut conn),
                build_session_for_cache_test,
                now,
            )
            .is_ok()
        {
            n += 1;
        }
        let later = now + Duration::from_secs(1);
        assert!(
            cache
                .get_or_insert_at(
                    &sprayed_key(n + 1),
                    Some(&mut conn),
                    build_session_for_cache_test,
                    later
                )
                .is_ok(),
            "a legitimate rekey a second later is served"
        );
    }

    #[test]
    fn the_session_cache_is_unlocked_while_a_session_is_built() {
        // The build is a KEM decapsulation; every datagram of every
        // connection looks its session up under this lock meanwhile.
        let cache = Arc::new(SessionCache::new());
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let in_build = cache.clone();
        std::thread::spawn(move || {
            let result = in_build.get_or_insert(&[0x4C; 32], None, || {
                let _ = in_build.entry_count();
                build_session_for_cache_test()
            });
            let _ = done_tx.send(result.is_ok());
        });
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(10)),
            Ok(true),
            "a lookup made during a build must not wait for the build"
        );
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn pq_one_connection_spraying_new_keys_leaves_the_exit_budget_to_the_others() {
        let cache = PqSessionCache::new();
        let exit_id = ExitId::from_bytes([0x3d; 16]);
        let (ek, secret, client) = establish_pq_session_for_cache_test(exit_id);
        let now = Instant::now();
        let mut sprayer = ConnCreateBudget::new();
        let built = (0..2_000)
            .filter(|&n| {
                cache
                    .establish_or_get_at(
                        &sprayed_key(n),
                        client.pq_ct(),
                        exit_id,
                        &secret,
                        Some(&mut sprayer),
                        now,
                    )
                    .is_ok()
            })
            .count();
        assert!(
            built <= CONN_SESSION_CREATE_BURST as usize,
            "one connection builds no more than its own share, built {built}"
        );
        assert!(
            cache
                .establish_or_get_at(&ek, client.pq_ct(), exit_id, &secret, None, now)
                .is_ok(),
            "a new client's setup still finds the exit-wide budget"
        );
    }

    #[test]
    fn epoch_replay_windows_rejects_duplicate_seq_in_same_epoch() {
        let mut w = EpochReplayWindows::default();
        assert!(w.check_and_record(1, 0).is_ok(), "first frame accepted");
        assert!(w.check_and_record(2, 0).is_ok(), "next seq accepted");
        assert!(
            w.check_and_record(1, 0).is_err(),
            "a replay of (seq=1, epoch=0) must be rejected before reaching the TUN"
        );
    }

    #[test]
    fn epoch_replay_windows_are_independent_per_epoch() {
        let mut w = EpochReplayWindows::default();
        assert!(w.check_and_record(5, 0).is_ok());
        // The same seq under a different epoch is a distinct (epoch, seq).
        assert!(w.check_and_record(5, 1).is_ok());
        // But a replay within epoch 1 is still rejected.
        assert!(w.check_and_record(5, 1).is_err());
    }

    #[test]
    fn epoch_replay_windows_bounds_retained_epochs() {
        let mut w = EpochReplayWindows::default();
        for epoch in 0..(REPLAY_EPOCHS_KEPT as u32 + 3) {
            assert!(w.check_and_record(1, epoch).is_ok());
        }
        assert!(
            w.windows.len() <= REPLAY_EPOCHS_KEPT,
            "retained epoch windows must stay bounded under a rekey flood"
        );
    }

    // ---- Shared datapath helpers (used by both the /v1 and /v2 pumps) ----

    /// Builds a minimal IPv4 packet (20-byte header) with the given dst.
    fn ipv4_packet_to(dst: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45; // version 4, IHL 5
        p[16..20].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn dst_ipv4_parses_v4_and_rejects_non_v4() {
        let pkt = ipv4_packet_to(Ipv4Addr::new(10, 66, 0, 7));
        assert_eq!(dst_ipv4(&pkt), Some(Ipv4Addr::new(10, 66, 0, 7)));
        assert_eq!(dst_ipv4(&[0x60u8; 40]), None, "IPv6 must not parse as v4");
        assert_eq!(dst_ipv4(&[0x45u8; 10]), None, "too short must be None");
    }

    #[tokio::test]
    async fn router_dispatches_each_packet_to_the_owning_ip() {
        // The core regression: two connections, each keyed by its own
        // allocated IPv4, must each receive ONLY their own reply packets
        // (the old shared-`tun.recv()` model sent each packet to a random
        // connection regardless of destination).
        let router = MultihopTunRouter::default();
        let ip_a = Ipv4Addr::new(10, 66, 0, 2);
        let ip_b = Ipv4Addr::new(10, 66, 0, 3);
        let (tx_a, mut rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip_a, tx_a);
        router.register(ip_b, tx_b);

        router.dispatch(&ipv4_packet_to(ip_a));
        router.dispatch(&ipv4_packet_to(ip_b));
        router.dispatch(&ipv4_packet_to(Ipv4Addr::new(10, 66, 0, 99))); // no route -> dropped

        assert_eq!(dst_ipv4(&rx_a.try_recv().unwrap()), Some(ip_a));
        assert!(rx_a.try_recv().is_err(), "A must get exactly its packet");
        assert_eq!(dst_ipv4(&rx_b.try_recv().unwrap()), Some(ip_b));
        assert!(rx_b.try_recv().is_err(), "B must get exactly its packet");
    }

    #[tokio::test]
    async fn the_node_counters_name_why_a_downlink_packet_was_not_delivered() {
        // The mirror of the uplink accounting, and the direction the
        // 2026-08-02 black-hole actually turned on: a reply arriving for a
        // tunnel address no live connection owns, and a connection whose
        // downlink channel is not draining, are two different faults and
        // must not share one number.
        // Deltas, and `>=`: the block is process-wide by design, so the
        // other router tests in this binary fold into it too. The exact
        // one-reason-per-fault arithmetic is asserted on an isolated block
        // in `metrics::tests`.
        let before = crate::metrics::downlink_snapshot();
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 41);
        // Capacity 1 and a receiver nobody reads: the second packet finds
        // the channel full.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        router.register(ip, tx);

        router.dispatch(&ipv4_packet_to(ip));
        assert_eq!(
            dst_ipv4(&rx.try_recv().expect("the first packet is delivered")),
            Some(ip)
        );

        router.dispatch(&ipv4_packet_to(ip));
        router.dispatch(&ipv4_packet_to(ip));
        router.dispatch(&ipv4_packet_to(Ipv4Addr::new(10, 66, 0, 99)));
        router.dispatch(&[0x45u8; 8]);
        let after = crate::metrics::downlink_snapshot();

        assert!(
            after.dropped_channel_full - before.dropped_channel_full >= 1,
            "the full channel is named as such: {} to {}",
            before.dropped_channel_full,
            after.dropped_channel_full
        );
        assert!(
            after.dropped_no_route - before.dropped_no_route >= 1,
            "an unowned tunnel address is named as such: {} to {}",
            before.dropped_no_route,
            after.dropped_no_route
        );
        assert!(
            after.dropped_unroutable - before.dropped_unroutable >= 1,
            "a packet with no parseable inner destination is named as such: {} to {}",
            before.dropped_unroutable,
            after.dropped_unroutable
        );
    }

    #[tokio::test]
    async fn router_prunes_route_when_receiver_dropped() {
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 5);
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip, tx);
        drop(rx); // connection gone
        router.dispatch(&ipv4_packet_to(ip));
        assert!(
            router.routes.0.lock().get(&ip).is_none(),
            "a closed-receiver route must be pruned on dispatch"
        );
    }

    /// Builds a minimal IPv4 TCP packet (20B header + 4B ports) so the
    /// 5-tuple flow hash applies, with a controllable source port.
    fn ipv4_tcp_packet(dst: Ipv4Addr, src_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[9] = 6; // TCP
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p
    }

    #[tokio::test]
    async fn router_bonded_slot_pins_flows_and_survives_sibling_unregister() {
        // Bonded multi-connection client: two channels under ONE IP.
        // Every packet of a given flow must land on the same channel
        // (per-flow ordering), and unregistering one channel must leave
        // the sibling serving the address.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 7);
        let (tx_a, mut rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        router.register(ip, tx_a.clone());
        router.register(ip, tx_b.clone());
        // Duplicate registration of the same channel must not stack.
        router.register(ip, tx_b.clone());
        assert_eq!(router.routes.0.lock().get(&ip).unwrap().senders.len(), 2);

        // 32 flows: each flow's 4 packets stay on one channel, and with
        // FNV over 32 distinct ports both channels get work.
        for port in 0..32u16 {
            for _ in 0..4 {
                router.dispatch(&ipv4_tcp_packet(ip, 40_000 + port));
            }
        }
        let drain = |rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>| {
            let mut by_port: HashMap<u16, usize> = HashMap::new();
            while let Ok(p) = rx.try_recv() {
                let port = u16::from_be_bytes([p[20], p[21]]);
                *by_port.entry(port).or_default() += 1;
            }
            by_port
        };
        let a_ports = drain(&mut rx_a);
        let b_ports = drain(&mut rx_b);
        assert!(
            !a_ports.is_empty() && !b_ports.is_empty(),
            "both channels must carry flows"
        );
        for (port, count) in a_ports.iter().chain(b_ports.iter()) {
            assert_eq!(
                *count, 4,
                "flow {port} split across channels (ordering broken)"
            );
        }
        assert!(
            a_ports.keys().all(|p| !b_ports.contains_key(p)),
            "a flow must be pinned to exactly one channel"
        );

        // Sibling unregister keeps the other channel serving the IP.
        router.unregister_if_owner(ip, &tx_a);
        assert_eq!(router.routes.0.lock().get(&ip).unwrap().senders.len(), 1);
        router.dispatch(&ipv4_tcp_packet(ip, 50_000));
        assert!(
            rx_b.try_recv().is_ok(),
            "survivor must receive after sibling unregister"
        );
        router.unregister_if_owner(ip, &tx_b);
        assert!(
            router.routes.0.lock().get(&ip).is_none(),
            "empty slot must be removed"
        );
    }

    // ---- reduced-MTU inner-packet adaptation (2026-07-15 SNCF incident) ----

    #[tokio::test]
    async fn downlink_follows_the_uplink_owner_not_the_hash() {
        // The shared-wallet collision fix: two INDEPENDENT sessions of one
        // account share a single sticky IP (two senders under one slot). A
        // flow's downlink must return to the SAME session its uplink used,
        // never to the sibling. To distinguish owner-routing from the old
        // hash-routing, we deliberately make the owner the channel the hash
        // would NOT have picked: success then proves the owner was followed.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 7);
        let peer = Ipv4Addr::new(93, 184, 216, 34);
        let (tx_a, mut rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip, tx_a.clone()); // senders[0]
        router.register(ip, tx_b.clone()); // senders[1]

        let uplink = ipv4_tcp_full(ip, peer, 51000, 443);
        let downlink = ipv4_tcp_full(peer, ip, 443, 51000);
        // The channel a blind 5-tuple hash would have chosen for the reply.
        let hash_idx = (warrenguard_transport_core::flow_hash_5tuple(&downlink).expect("tcp hashes")
            as usize)
            % 2;

        if hash_idx == 0 {
            // Hash would pick A; make B the flow's uplink owner.
            router.note_uplink(&uplink, &tx_b);
            router.dispatch(&downlink);
            assert!(
                rx_b.try_recv().is_ok(),
                "reply must follow owner B, not hash A"
            );
            assert!(
                rx_a.try_recv().is_err(),
                "hash-picked A must NOT receive it"
            );
        } else {
            // Hash would pick B; make A the flow's uplink owner.
            router.note_uplink(&uplink, &tx_a);
            router.dispatch(&downlink);
            assert!(
                rx_a.try_recv().is_ok(),
                "reply must follow owner A, not hash B"
            );
            assert!(
                rx_b.try_recv().is_err(),
                "hash-picked B must NOT receive it"
            );
        }
    }

    #[tokio::test]
    async fn sessions_on_distinct_ips_never_cross_deliver_even_with_identical_ports() {
        // The structural per-session ownership: each live session of one
        // wallet now holds its OWN inner IP, so the downlink route key (the
        // destination address) identifies exactly one session, even in the
        // shape no flow demux can split on a SHARED IP: both sessions using
        // identical inner ports to the same peer (identical 5-tuples
        // collapse in the kernel NAT; ICMP has no ports and fans out
        // round-robin).
        let router = MultihopTunRouter::default();
        let ip_a = Ipv4Addr::new(10, 66, 0, 7);
        let ip_b = Ipv4Addr::new(10, 66, 0, 8);
        let peer = Ipv4Addr::new(1, 1, 1, 1);
        let (tx_a, mut rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip_a, tx_a.clone());
        router.register(ip_b, tx_b.clone());

        let down_a = ipv4_tcp_full(peer, ip_a, 443, 51000);
        let down_b = ipv4_tcp_full(peer, ip_b, 443, 51000);
        router.dispatch(&down_a);
        router.dispatch(&down_b);
        assert_eq!(
            rx_a.try_recv().expect("session A gets its reply"),
            down_a,
            "session A must receive exactly its own downlink"
        );
        assert_eq!(
            rx_b.try_recv().expect("session B gets its reply"),
            down_b,
            "session B must receive exactly its own downlink"
        );
        assert!(rx_a.try_recv().is_err(), "no cross-delivery to A");
        assert!(rx_b.try_recv().is_err(), "no cross-delivery to B");
    }

    #[tokio::test]
    async fn downlink_falls_back_to_hash_when_owner_departed() {
        // If the flow's learned owner has left (its channel pruned), the
        // downlink must fall back to the hash over the survivors instead of
        // black-holing the flow.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 8);
        let peer = Ipv4Addr::new(1, 1, 1, 1);
        let (tx_a, rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip, tx_a.clone());
        router.register(ip, tx_b.clone());

        let uplink = ipv4_tcp_full(ip, peer, 40000, 443);
        let downlink = ipv4_tcp_full(peer, ip, 443, 40000);
        router.note_uplink(&uplink, &tx_a);
        // A leaves: receiver dropped then channel unregistered.
        drop(rx_a);
        router.unregister_if_owner(ip, &tx_a);

        router.dispatch(&downlink);
        assert!(
            rx_b.try_recv().is_ok(),
            "with the owner gone the flow must fall back to the survivor"
        );
    }

    #[tokio::test]
    async fn stale_predecessor_is_evicted_and_flow_repins_to_live_successor() {
        // The 2026-07-16 incident shape: a fast single-hop -> multihop
        // reconnect keeps the SAME sticky inner IP, so the client's
        // established flow stays owned (first-writer-wins) by the just-closed
        // connection's downlink channel. That predecessor's QUIC leg is dead
        // but its mpsc channel is still OPEN (its TX task drains it into the
        // dying leg), so `try_send` returns Ok and the reply black-holes with
        // no `Closed` to trigger a re-route. The takeover re-check must catch
        // the frozen predecessor and re-pin the flow to the live successor.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 166);
        let peer = Ipv4Addr::new(93, 184, 216, 34);
        // Predecessor: channel stays open (rx kept), so dispatch to it is Ok.
        let (tx_pred, mut rx_pred) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_succ, mut rx_succ) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_pred = Arc::new(AtomicU64::new(7)); // frozen from here on
        let act_succ = Arc::new(AtomicU64::new(0));

        router.register(ip, tx_pred.clone());
        router.attach_liveness(ip, &tx_pred, act_pred.clone(), None);
        // The client's established flow was learned to the predecessor.
        let uplink = ipv4_tcp_full(ip, peer, 51000, 443);
        let downlink = ipv4_tcp_full(peer, ip, 443, 51000);
        router.note_uplink(&uplink, &tx_pred);

        // Successor takes over the same sticky IP.
        router.register(ip, tx_succ.clone());
        let mut snapshot = {
            router.attach_liveness(ip, &tx_succ, act_succ.clone(), None);
            router.snapshot_predecessors(ip, &tx_succ)
        };
        assert_eq!(
            snapshot.len(),
            1,
            "the predecessor must be seen as a takeover"
        );

        // Before the re-check: the reply black-holes into the dead-but-open
        // predecessor, exactly as in production.
        router.dispatch(&downlink);
        assert!(
            rx_pred.try_recv().is_ok(),
            "pre-fix: reply goes to the dead predecessor's open channel"
        );
        assert!(
            rx_succ.try_recv().is_err(),
            "pre-fix: the live successor receives nothing"
        );

        // The successor is alive (its RX task advanced its counter); the
        // predecessor stayed silent (frozen). The re-check evicts it.
        act_succ.fetch_add(3, Ordering::Relaxed);
        let evicted = router.evict_stale_predecessors(ip, &mut snapshot, true);
        assert_eq!(evicted.total(), 1, "the frozen predecessor must be evicted");

        // Now the re-used flow re-pins to the sole live sender.
        router.dispatch(&downlink);
        assert!(
            rx_succ.try_recv().is_ok(),
            "post-fix: the reply must reach the live successor"
        );
        assert!(
            rx_pred.try_recv().is_err(),
            "post-fix: nothing more may reach the evicted predecessor"
        );
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            1,
            "the stale predecessor's channel must be gone"
        );
    }

    #[tokio::test]
    async fn live_predecessor_is_never_evicted_on_takeover() {
        // A genuinely live same-pubkey owner (two active devices on one
        // wallet share the sticky IP) must keep its route and its owned flow:
        // its inbound-activity counter advances, so the takeover re-check
        // leaves it untouched (first-writer-wins preserved for a live owner).
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 200);
        let peer = Ipv4Addr::new(1, 1, 1, 1);
        let (tx_live, mut rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_new, mut rx_new) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_live = Arc::new(AtomicU64::new(100));
        let act_new = Arc::new(AtomicU64::new(0));

        router.register(ip, tx_live.clone());
        router.attach_liveness(ip, &tx_live, act_live.clone(), None);
        let uplink = ipv4_tcp_full(ip, peer, 40000, 443);
        let downlink = ipv4_tcp_full(peer, ip, 443, 40000);
        router.note_uplink(&uplink, &tx_live);

        router.register(ip, tx_new.clone());
        router.attach_liveness(ip, &tx_new, act_new.clone(), None);
        let mut snapshot = router.snapshot_predecessors(ip, &tx_new);
        assert_eq!(snapshot.len(), 1);

        // The incumbent keeps serving traffic during the window.
        act_live.fetch_add(5, Ordering::Relaxed);
        let evicted = router.evict_stale_predecessors(ip, &mut snapshot, true);
        assert_eq!(evicted.total(), 0, "a live owner must never be evicted");
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            2,
            "both channels must remain registered"
        );

        // Its owned flow still returns to it, not the newcomer.
        router.dispatch(&downlink);
        assert!(rx_live.try_recv().is_ok(), "the live owner keeps its flow");
        assert!(
            rx_new.try_recv().is_err(),
            "the newcomer must not steal the live owner's reply"
        );
    }

    /// Two senders on one address, the second a newcomer: the takeover the
    /// re-check judges, and both senders' liveness handles.
    struct Takeover {
        router: MultihopTunRouter,
        ip: Ipv4Addr,
        old_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        old_activity: Arc<AtomicU64>,
        old_quic: Arc<FakePeer>,
        new_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        new_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        snapshot: Vec<PredecessorSnapshot>,
    }

    const REMOTE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    impl Takeover {
        /// The old sender carried the flow `REMOTE:443 <-> ip:40000` on its
        /// uplink before the newcomer came.
        fn new() -> Self {
            let router = MultihopTunRouter::default();
            let ip = Ipv4Addr::new(10, 66, 0, 177);
            let (old_tx, old_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
            let (new_tx, new_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
            let old_activity = Arc::new(AtomicU64::new(7));
            let old_quic = FakePeer::new();
            router.register(ip, old_tx.clone());
            router.attach_liveness(ip, &old_tx, old_activity.clone(), Some(old_quic.clone()));
            router.note_uplink(&ipv4_tcp_full(ip, REMOTE, 40000, 443), &old_tx);
            router.register(ip, new_tx.clone());
            router.attach_liveness(
                ip,
                &new_tx,
                Arc::new(AtomicU64::new(0)),
                Some(FakePeer::new()),
            );
            let snapshot = router.snapshot_predecessors(ip, &new_tx);
            assert_eq!(
                snapshot.len(),
                1,
                "the old sender is the takeover's predecessor"
            );
            Self {
                router,
                ip,
                old_rx,
                old_activity,
                old_quic,
                new_tx,
                new_rx,
                snapshot,
            }
        }

        /// One look of the re-check, before the window is over.
        fn look(&mut self) {
            let evicted = self
                .router
                .evict_stale_predecessors(self.ip, &mut self.snapshot, false);
            assert_eq!(
                evicted.total(),
                0,
                "nothing is evicted before the window ends"
            );
        }

        /// `count` downlink packets of flows no uplink taught the exit.
        fn new_flows(&self, count: u16) {
            for port in 0..count {
                self.router
                    .dispatch(&ipv4_tcp_full(REMOTE, self.ip, 443, 50000 + port));
            }
        }

        fn received(rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>) -> usize {
            let mut n = 0;
            while rx.try_recv().is_ok() {
                n += 1;
            }
            n
        }
    }

    #[tokio::test]
    async fn a_predecessor_silent_since_a_takeover_takes_no_new_flow_after_the_first_look() {
        // A client killed without a close, or whose close was dropped, leaves
        // its connections open at the exit. A successor of the same key placed
        // on its address (a restart that names it, an overlap swap) shared
        // every new flow and every ICMP reply with connections nobody read,
        // until their 25 s idle timeout: about half the downlink lost
        // (`round5/desk-twohop`, 2026-12-05). A predecessor that has sent
        // nothing at any level since the newcomer came is out of the share at
        // the re-check's first look.
        let mut t = Takeover::new();

        t.look();
        t.new_flows(32);

        assert_eq!(
            Takeover::received(&mut t.old_rx),
            0,
            "no new flow may go to a sender silent since its successor came"
        );
        assert_eq!(Takeover::received(&mut t.new_rx), 32);
    }

    #[tokio::test]
    async fn the_look_that_replaces_a_predecessor_asks_the_address_to_relearn_once() {
        // Its successor must announce again the flows it already carried, or
        // the ones the predecessor had learned stay with it.
        let mut t = Takeover::new();
        let relearn = t.router.relearn_generation(t.ip);
        let at_start = relearn.load(Ordering::Relaxed);

        t.look();
        let after_first = relearn.load(Ordering::Relaxed);
        t.look();

        assert_ne!(
            after_first, at_start,
            "the first look replaces the silent predecessor"
        );
        assert_eq!(
            relearn.load(Ordering::Relaxed),
            after_first,
            "a predecessor already replaced is not news"
        );
    }

    #[tokio::test]
    async fn a_silent_predecessor_s_flow_goes_to_the_successor_that_carries_it() {
        // The restarted client reuses its old 5-tuple (the same forwarded
        // port towards the same peer): first-writer-wins kept the reply on
        // the dead sender until the window ended.
        let mut t = Takeover::new();
        t.look();

        t.router
            .note_uplink(&ipv4_tcp_full(t.ip, REMOTE, 40000, 443), &t.new_tx);
        t.router.dispatch(&ipv4_tcp_full(REMOTE, t.ip, 443, 40000));

        assert_eq!(
            Takeover::received(&mut t.new_rx),
            1,
            "the flow follows its carrier"
        );
        assert_eq!(Takeover::received(&mut t.old_rx), 0);
    }

    #[tokio::test]
    async fn a_predecessor_still_acking_keeps_its_share_and_its_flow() {
        // A make-before-break swap: the old session sends nothing of its own
        // after the swap, but it still reads what the exit sends it (the
        // client hands it to the new one until it closes the old one, about
        // a second later) and ACKs it. It must lose nothing before its close.
        let mut t = Takeover::new();
        t.old_quic.packets.fetch_add(3, Ordering::Relaxed);

        t.look();
        t.new_flows(64);
        t.router.dispatch(&ipv4_tcp_full(REMOTE, t.ip, 443, 40000));

        assert!(
            Takeover::received(&mut t.old_rx) > 1,
            "a sender whose QUIC peer still speaks keeps its share of new flows and its own flow"
        );
        assert!(Takeover::received(&mut t.new_rx) > 0);
    }

    #[tokio::test]
    async fn a_predecessor_silent_at_the_first_look_and_heard_again_takes_its_share_back() {
        // Under idle cover a live bonded leg can be silent for many seconds
        // after a sibling's setup: out of the share while it is, it must be
        // back in it as soon as it speaks, and keep its learned flow
        // throughout.
        let mut t = Takeover::new();
        t.look();
        t.router.dispatch(&ipv4_tcp_full(REMOTE, t.ip, 443, 40000));
        assert_eq!(
            Takeover::received(&mut t.old_rx),
            1,
            "a learned flow no other sender carried stays with its owner"
        );

        t.old_activity.fetch_add(1, Ordering::Relaxed);
        t.look();
        t.new_flows(64);

        assert!(
            Takeover::received(&mut t.old_rx) > 0,
            "a predecessor heard again takes new flows again"
        );
    }

    /// The relay of a two-hop client is killed: the client rebuilds its bond
    /// through the relay's next process within a fraction of a second and
    /// keeps its address, while the exit still holds the dead legs, which no
    /// close reaches. Until a look marks them replaced, every flow the exit
    /// has not learned (ICMP, a new TCP flow) is spread over the dead legs
    /// too and lost. The look must come within a round trip or two of the
    /// takeover, not after the 2 s of the silence re-check (measured on the
    /// third Hetzner bench: about 2.2 s of tunnel pings lost after each kill
    /// of the entry, doc 107 section 23.17 of warren-core).
    #[tokio::test(start_paused = true)]
    async fn a_dead_predecessor_takes_no_new_flow_well_before_the_silence_recheck() {
        let router = Arc::new(MultihopTunRouter::default());
        let ip = Ipv4Addr::new(10, 66, 0, 181);
        let (dead_tx, mut dead_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        let (new_tx, mut new_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        router.register(ip, dead_tx.clone());
        router.attach_liveness(
            ip,
            &dead_tx,
            Arc::new(AtomicU64::new(9)),
            Some(FakePeer::new()),
        );
        router.register(ip, new_tx.clone());
        arm_takeover_recheck(
            &router,
            &new_tx,
            ip,
            None,
            &Arc::new(AtomicU64::new(0)),
            Some(FakePeer::new()),
        );
        tokio::task::yield_now().await;

        tokio::time::sleep(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
        for port in 0..64 {
            router.dispatch(&ipv4_tcp_full(REMOTE, ip, 443, 50000 + port));
        }

        assert_eq!(
            Takeover::received(&mut dead_rx),
            0,
            "half a second after the takeover a dead leg must take no new flow"
        );
        assert_eq!(Takeover::received(&mut new_rx), 64);
    }

    /// The early look never convicts: a predecessor that answers after it is
    /// back in the share at the next look, and nothing is evicted before the
    /// end of the silence window.
    #[tokio::test(start_paused = true)]
    async fn the_early_look_evicts_nothing_and_a_predecessor_heard_later_takes_its_share_back() {
        let router = Arc::new(MultihopTunRouter::default());
        let ip = Ipv4Addr::new(10, 66, 0, 182);
        let (old_tx, mut old_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        let (new_tx, _new_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        let old_activity = Arc::new(AtomicU64::new(9));
        let old_quic = FakePeer::new();
        router.register(ip, old_tx.clone());
        router.attach_liveness(ip, &old_tx, old_activity.clone(), Some(old_quic.clone()));
        router.register(ip, new_tx.clone());
        arm_takeover_recheck(
            &router,
            &new_tx,
            ip,
            None,
            &Arc::new(AtomicU64::new(0)),
            Some(FakePeer::new()),
        );
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;

        old_quic.packets.fetch_add(1, Ordering::Relaxed);
        old_activity.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(TAKEOVER_STALE_RECHECK).await;
        tokio::task::yield_now().await;
        for port in 0..64 {
            router.dispatch(&ipv4_tcp_full(REMOTE, ip, 443, 50000 + port));
        }

        assert!(
            Takeover::received(&mut old_rx) > 0,
            "a predecessor heard after the early look takes new flows again"
        );
        assert_eq!(
            router
                .routes
                .0
                .lock()
                .get(&ip)
                .map(|slot| slot.senders.len()),
            Some(2),
            "the early look evicts nothing"
        );
    }

    /// Test double for a downlink owner's QUIC connection.
    struct FakePeer {
        packets: AtomicU64,
        closed: std::sync::atomic::AtomicBool,
        close_calls: AtomicU64,
    }

    impl FakePeer {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                packets: AtomicU64::new(0),
                closed: std::sync::atomic::AtomicBool::new(false),
                close_calls: AtomicU64::new(0),
            })
        }
    }

    impl PeerLiveness for FakePeer {
        fn packets_from_peer(&self) -> u64 {
            self.packets.load(Ordering::Relaxed)
        }
        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::Relaxed)
        }
        fn close(&self) {
            self.close_calls.fetch_add(1, Ordering::Relaxed);
            self.closed.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn an_idle_predecessor_whose_quic_peer_still_speaks_is_never_evicted() {
        // The defect this guards: a live session that simply has no
        // application traffic during the re-check window (a phone between
        // requests, a client between two egress probes) used to be read as
        // "peer went silent" and evicted, which handed its flows to the
        // newcomer and black-holed it for the rest of its life. Its QUIC peer
        // never stopped speaking (keep-alive PINGs and ACKs), so that is the
        // signal the verdict must rest on.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 20);
        let peer_addr = Ipv4Addr::new(1, 1, 1, 1);
        let (tx_idle, mut rx_idle) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_new, mut rx_new) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_idle = Arc::new(AtomicU64::new(42));
        let quic_idle = FakePeer::new();

        router.register(ip, tx_idle.clone());
        router.attach_liveness(ip, &tx_idle, act_idle, Some(quic_idle.clone()));
        let uplink = ipv4_tcp_full(ip, peer_addr, 40000, 443);
        let downlink = ipv4_tcp_full(peer_addr, ip, 443, 40000);
        router.note_uplink(&uplink, &tx_idle);

        router.register(ip, tx_new.clone());
        router.attach_liveness(ip, &tx_new, Arc::new(AtomicU64::new(0)), None);
        let mut snapshot = router.snapshot_predecessors(ip, &tx_new);
        assert_eq!(snapshot.len(), 1);

        // No application datagram all window long, but the QUIC peer keeps
        // sending (keep-alive / ACK): this session is alive.
        quic_idle.packets.fetch_add(7, Ordering::Relaxed);
        let evicted = router.evict_stale_predecessors(ip, &mut snapshot, true);

        assert_eq!(
            evicted.total(),
            0,
            "an app-idle owner whose QUIC peer still speaks MUST keep its route"
        );
        router.dispatch(&downlink);
        assert!(
            rx_idle.try_recv().is_ok(),
            "the idle owner must still receive its own flow"
        );
        assert!(
            rx_new.try_recv().is_err(),
            "the newcomer must not steal an app-idle live owner's reply"
        );
    }

    /// A bonded client under idle cover, the default, runs no QUIC
    /// keep-alive: an idle leg's next packet is a cover dummy or a
    /// path-health probe, many seconds after the takeover that a sibling's
    /// setup triggers. Every connect registers such siblings, so a re-check
    /// that convicts before the leg's own idle timeout could close it takes
    /// live legs out of the bond's downlink at every connect.
    #[tokio::test(start_paused = true)]
    async fn a_predecessor_that_speaks_before_its_idle_timeout_keeps_its_route() {
        let router = Arc::new(MultihopTunRouter::default());
        let ip = Ipv4Addr::new(10, 66, 0, 167);
        let (tx_idle, _rx_idle) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_new, _rx_new) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_idle = Arc::new(AtomicU64::new(3));
        let quic_idle = FakePeer::new();
        router.register(ip, tx_idle.clone());
        router.attach_liveness(ip, &tx_idle, act_idle.clone(), Some(quic_idle.clone()));
        router.register(ip, tx_new.clone());
        arm_takeover_recheck(
            &router,
            &tx_new,
            ip,
            None,
            &Arc::new(AtomicU64::new(0)),
            None,
        );
        tokio::task::yield_now().await;

        let speaks_at =
            Duration::from_secs(warrenguard_transport_core::CLIENT_MAX_IDLE_TIMEOUT_SECS - 1);
        let settle = 2 * TAKEOVER_STALE_RECHECK * TAKEOVER_STALE_ROUNDS;
        let mut elapsed = Duration::ZERO;
        while elapsed < speaks_at + settle {
            if elapsed == speaks_at {
                // One cover dummy: an application datagram, and a QUIC packet.
                act_idle.fetch_add(1, Ordering::Relaxed);
                quic_idle.packets.fetch_add(1, Ordering::Relaxed);
            }
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            elapsed += Duration::from_secs(1);
        }

        assert_eq!(
            router
                .routes
                .0
                .lock()
                .get(&ip)
                .map(|slot| slot.senders.len()),
            Some(2),
            "a leg that shows life before its idle timeout must keep its downlink route"
        );
    }

    #[tokio::test]
    async fn a_predecessor_whose_quic_connection_is_closed_is_evicted_before_the_silence_window() {
        // A closed connection is dead beyond doubt, so it costs nothing to
        // wait for: evicting it on the first look re-pins the re-used flows
        // faster than the silence verdict ever could.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 21);
        let peer_addr = Ipv4Addr::new(1, 1, 1, 1);
        let (tx_dead, _rx_dead) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_new, mut rx_new) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_dead = Arc::new(AtomicU64::new(5));
        let quic_dead = FakePeer::new();

        router.register(ip, tx_dead.clone());
        router.attach_liveness(ip, &tx_dead, act_dead.clone(), Some(quic_dead.clone()));
        let uplink = ipv4_tcp_full(ip, peer_addr, 40001, 443);
        let downlink = ipv4_tcp_full(peer_addr, ip, 443, 40001);
        router.note_uplink(&uplink, &tx_dead);

        router.register(ip, tx_new.clone());
        router.attach_liveness(ip, &tx_new, Arc::new(AtomicU64::new(0)), None);
        let mut snapshot = router.snapshot_predecessors(ip, &tx_new);

        // Counters even advance, so only the closed state can convict it.
        act_dead.fetch_add(3, Ordering::Relaxed);
        quic_dead.packets.fetch_add(3, Ordering::Relaxed);
        quic_dead
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let evicted = router.evict_stale_predecessors(ip, &mut snapshot, false);

        assert_eq!(
            evicted.total(),
            1,
            "a closed connection must be evicted at once"
        );
        router.dispatch(&downlink);
        assert!(
            rx_new.try_recv().is_ok(),
            "the flow must re-pin to the live successor"
        );
    }

    #[tokio::test]
    async fn a_fully_silent_predecessor_survives_until_the_final_round() {
        // The silence verdict is only allowed on the last round, so a peer
        // that speaks anywhere inside the window is never convicted by a
        // single unlucky sample.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 22);
        let (tx_pred, _rx_pred) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_new, _rx_new) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let quic_pred = FakePeer::new();

        router.register(ip, tx_pred.clone());
        router.attach_liveness(
            ip,
            &tx_pred,
            Arc::new(AtomicU64::new(1)),
            Some(quic_pred.clone()),
        );
        router.register(ip, tx_new.clone());
        router.attach_liveness(ip, &tx_new, Arc::new(AtomicU64::new(0)), None);
        let mut snapshot = router.snapshot_predecessors(ip, &tx_new);

        assert_eq!(
            router.evict_stale_predecessors(ip, &mut snapshot, false),
            Evictions::default(),
            "silence alone must not convict before the final round"
        );
        assert_eq!(
            router.evict_stale_predecessors(ip, &mut snapshot, true),
            Evictions {
                silent: 1,
                ..Evictions::default()
            },
            "a peer silent at BOTH levels through the whole window is dead"
        );
    }

    #[tokio::test]
    async fn an_eviction_is_attributed_to_what_actually_proved_the_owner_dead() {
        // A scrape that cannot tell a closed connection from a convicted
        // silence cannot tell a healthy reconnect churn from an exit
        // convicting live sessions, which is the failure the silence
        // verdict is one bug away from.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 23);
        let (tx_closed, _rx_closed) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_silent, _rx_silent) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_new, _rx_new) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let quic_closed = FakePeer::new();
        quic_closed
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);

        for (tx, peer) in [
            (&tx_closed, Some(quic_closed as Arc<dyn PeerLiveness>)),
            (&tx_silent, Some(FakePeer::new() as Arc<dyn PeerLiveness>)),
        ] {
            router.register(ip, tx.clone());
            router.attach_liveness(ip, tx, Arc::new(AtomicU64::new(1)), peer);
        }
        router.register(ip, tx_new.clone());
        router.attach_liveness(ip, &tx_new, Arc::new(AtomicU64::new(0)), None);
        let mut snapshot = router.snapshot_predecessors(ip, &tx_new);
        assert_eq!(snapshot.len(), 2);

        let evicted = router.evict_stale_predecessors(ip, &mut snapshot, true);

        assert_eq!(
            evicted,
            Evictions {
                closed: 1,
                silent: 1
            },
            "each verdict must be counted under its own reason"
        );
        assert_eq!(evicted.total(), 2);
    }

    /// Registers `tx` under `ip` carrying the liveness handles the exit's rx
    /// pump attaches in production, which is what makes a sender judgeable.
    fn register_watched(
        router: &MultihopTunRouter,
        ip: Ipv4Addr,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        activity: &Arc<AtomicU64>,
        peer: &Arc<FakePeer>,
    ) {
        router.register(ip, tx.clone());
        router.attach_liveness(ip, tx, activity.clone(), Some(peer.clone()));
    }

    /// One patrol round's worth of a live owner: its rx pump advanced its
    /// application counter and its QUIC peer sent something.
    fn breathe(activity: &Arc<AtomicU64>, peer: &Arc<FakePeer>) {
        activity.fetch_add(1, Ordering::Relaxed);
        peer.packets.fetch_add(1, Ordering::Relaxed);
    }

    #[tokio::test]
    async fn at_capacity_a_registration_sacrifices_a_closed_sender_before_the_oldest() {
        // Oldest-first at the cap is a hazard exactly when the cap is
        // reached for the wrong reason: a slot filled with dead senders
        // makes the ONE live channel the oldest, so the next registration
        // silently takes down the only owner that was still serving.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 40);
        let (tx_oldest, _rx_oldest) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        register_watched(
            &router,
            ip,
            &tx_oldest,
            &Arc::new(AtomicU64::new(1)),
            &FakePeer::new(),
        );
        // Fill the rest of the slot with connections that have since closed.
        let mut dead = Vec::new();
        for _ in 1..MAX_SENDERS_PER_IP {
            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
            let quic = FakePeer::new();
            quic.closed
                .store(true, std::sync::atomic::Ordering::Relaxed);
            register_watched(&router, ip, &tx, &Arc::new(AtomicU64::new(1)), &quic);
            dead.push((tx, rx));
        }

        let (tx_new, _rx_new) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip, tx_new.clone());

        let routes = router.routes.0.lock();
        let slot = routes.get(&ip).expect("the slot must still exist");
        assert_eq!(
            slot.senders.len(),
            MAX_SENDERS_PER_IP,
            "the slot must stay at its cap"
        );
        assert!(
            slot.senders.iter().any(|s| s.tx.same_channel(&tx_oldest)),
            "the live sender must survive the registration that hit the cap"
        );
    }

    #[tokio::test]
    async fn at_capacity_the_sacrificed_senders_connection_is_closed() {
        // One identity's connections share its sticky address, so the slot cap
        // is the per-identity connection cap. Dropping the oldest channel from
        // the fan-out and leaving its connection open let one key pile up
        // connections without bound: each kept its uplink and its exit state.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 41);
        let oldest = FakePeer::new();
        let (tx_oldest, _rx_oldest) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        register_watched(
            &router,
            ip,
            &tx_oldest,
            &Arc::new(AtomicU64::new(1)),
            &oldest,
        );
        let mut live = Vec::new();
        for _ in 1..MAX_SENDERS_PER_IP {
            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
            let peer = FakePeer::new();
            register_watched(&router, ip, &tx, &Arc::new(AtomicU64::new(1)), &peer);
            live.push((tx, rx, peer));
        }

        let (tx_new, _rx_new) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip, tx_new.clone());

        assert_eq!(
            oldest.close_calls.load(Ordering::Relaxed),
            1,
            "the connection whose channel was pushed out must be closed, not left serving an uplink"
        );
        assert!(
            live.iter()
                .all(|(_, _, p)| p.close_calls.load(Ordering::Relaxed) == 0),
            "only the sacrificed sender's connection may be closed"
        );
    }

    #[tokio::test]
    async fn the_patrol_evicts_a_closed_sender_from_a_shared_slot_with_no_takeover() {
        // The corner the takeover re-check cannot cover: a serve task whose
        // teardown raced or died leaves its channel in the slot, and no
        // reconnect ever arms a look at it. Nothing here registers a
        // successor or dispatches a packet, so only the patrol can act.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 30);
        let (tx_dead, _rx_dead) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_live, _rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let quic_dead = FakePeer::new();
        quic_dead
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        register_watched(
            &router,
            ip,
            &tx_dead,
            &Arc::new(AtomicU64::new(1)),
            &quic_dead,
        );
        register_watched(
            &router,
            ip,
            &tx_live,
            &Arc::new(AtomicU64::new(1)),
            &FakePeer::new(),
        );

        let mut state = HashMap::new();
        let round = router.routes.patrol_round(&mut state);

        assert_eq!(
            round.evicted,
            Evictions {
                closed: 1,
                silent: 0
            },
            "a closed connection is dead beyond doubt, on the very first look"
        );
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            1,
            "the closed sender's channel must be gone from the slot"
        );
    }

    #[tokio::test]
    async fn the_patrol_convicts_a_fully_silent_sender_only_after_the_whole_window() {
        // Silence at both levels is the only other death certificate, and it
        // is worth nothing until the whole window has passed: a single
        // unlucky sample is how a live owner loses its route.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 31);
        let (tx_frozen, _rx_frozen) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_live, _rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_live = Arc::new(AtomicU64::new(0));
        let quic_live = FakePeer::new();
        register_watched(
            &router,
            ip,
            &tx_frozen,
            &Arc::new(AtomicU64::new(9)),
            &FakePeer::new(),
        );
        register_watched(&router, ip, &tx_live, &act_live, &quic_live);

        let mut state = HashMap::new();
        // The first round only takes the baselines, so the verdict lands one
        // round after the window is full.
        for round in 1..=PATROL_SILENT_ROUNDS {
            breathe(&act_live, &quic_live);
            let r = router.routes.patrol_round(&mut state);
            assert_eq!(
                r.evicted.total(),
                0,
                "round {round} of {PATROL_SILENT_ROUNDS} must not convict yet"
            );
            assert_eq!(router.routes.0.lock().get(&ip).unwrap().senders.len(), 2);
        }
        breathe(&act_live, &quic_live);
        let r = router.routes.patrol_round(&mut state);

        assert_eq!(
            r.evicted,
            Evictions {
                closed: 0,
                silent: 1
            },
            "a sender silent at both levels for the whole window is dead"
        );
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            1,
            "only the live sender may survive the window"
        );
    }

    #[tokio::test]
    async fn the_patrol_never_convicts_a_sender_whose_quic_peer_still_speaks() {
        // The 2026-08-02 regression guard, and the shape the patrol meets
        // most often: on a multi-hop session the exit's QUIC peer is the
        // RELAY, whose ACKs of the exit's own downlink sends keep arriving
        // long after the client behind it is gone. Application silence alone
        // must never convict, however long it lasts.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 32);
        let (tx_idle, _rx_idle) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_live, _rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_live = Arc::new(AtomicU64::new(0));
        let quic_live = FakePeer::new();
        let quic_idle = FakePeer::new();
        register_watched(
            &router,
            ip,
            &tx_idle,
            &Arc::new(AtomicU64::new(3)),
            &quic_idle,
        );
        register_watched(&router, ip, &tx_live, &act_live, &quic_live);

        let mut state = HashMap::new();
        for round in 1..=(PATROL_STALE_ROUNDS + 4) {
            // No application datagram ever, but the relay keeps ACKing.
            quic_idle.packets.fetch_add(1, Ordering::Relaxed);
            breathe(&act_live, &quic_live);
            let r = router.routes.patrol_round(&mut state);
            assert_eq!(
                r.evicted.total(),
                0,
                "round {round}: an app-idle owner whose peer speaks MUST keep its route"
            );
        }
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            2,
            "both channels must survive an arbitrarily long application silence"
        );
    }

    #[tokio::test]
    async fn the_patrol_counts_a_long_app_silent_sender_it_is_not_allowed_to_convict() {
        // The visibility half of the net: the senders the patrol must leave
        // alone are exactly the ones the incident was made of, so the node
        // has to be able to say how many of them it is carrying.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 33);
        let (tx_idle, _rx_idle) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_live, _rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_live = Arc::new(AtomicU64::new(0));
        let quic_live = FakePeer::new();
        let quic_idle = FakePeer::new();
        register_watched(
            &router,
            ip,
            &tx_idle,
            &Arc::new(AtomicU64::new(3)),
            &quic_idle,
        );
        register_watched(&router, ip, &tx_live, &act_live, &quic_live);

        let mut state = HashMap::new();
        for round in 1..=PATROL_STALE_ROUNDS {
            quic_idle.packets.fetch_add(1, Ordering::Relaxed);
            breathe(&act_live, &quic_live);
            let r = router.routes.patrol_round(&mut state);
            assert_eq!(r.stale, 0, "round {round} is still inside the threshold");
        }
        quic_idle.packets.fetch_add(1, Ordering::Relaxed);
        breathe(&act_live, &quic_live);
        let r = router.routes.patrol_round(&mut state);

        assert_eq!(
            r.stale, 1,
            "past the threshold the app-silent sender must be reported"
        );
    }

    #[tokio::test]
    async fn a_sender_reported_stale_takes_no_share_of_the_downlink_hash() {
        // Measured 2026-08-24 on exit-fi-hel1: the patrol recognises a sender
        // that has carried no application traffic for the whole stale window
        // and counts it into `stale_senders`, but is deliberately not allowed
        // to convict it (a live-but-idle client must keep its route,
        // 2026-08-02). It stayed a FULL member of the fan-out, so `dispatch`
        // kept hashing flows onto it and every flow that landed there
        // black-holed in silence: the predecessor's mpsc channel is still
        // open, so `try_send` returns Ok and the packet is swallowed with no
        // `Closed` to trigger a re-route. On the wire that is a tunnel
        // reporting every leg healthy while a share of the flows never come
        // back. Being reported stale must therefore mean "no flow is hashed
        // here any more", without evicting: the sender stays registered and
        // serves again the moment it carries traffic.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 91);
        let peer = Ipv4Addr::new(1, 1, 1, 1);
        let (tx_stale, mut rx_stale) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let (tx_live, mut rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let act_stale = Arc::new(AtomicU64::new(3)); // frozen from here on
        let act_live = Arc::new(AtomicU64::new(0));
        let quic_stale = FakePeer::new();
        let quic_live = FakePeer::new();
        register_watched(&router, ip, &tx_stale, &act_stale, &quic_stale);
        register_watched(&router, ip, &tx_live, &act_live, &quic_live);

        // Drive the patrol past the stale window. The idle sender's QUIC peer
        // keeps speaking (keep-alives, exit-side idle cover), which is exactly
        // what makes it un-convictable, so only the application counter can
        // tell it apart.
        let mut state = HashMap::new();
        let mut reported = 0;
        for _ in 1..=(PATROL_STALE_ROUNDS + 1) {
            quic_stale.packets.fetch_add(1, Ordering::Relaxed);
            breathe(&act_live, &quic_live);
            reported = router.routes.patrol_round(&mut state).stale;
        }
        assert_eq!(reported, 1, "precondition: the patrol reports it stale");

        // Enough distinct 5-tuples that both halves of a two-way hash would be
        // exercised many times over.
        let flows = 64u16;
        for src_port in 40000..40000 + flows {
            router.dispatch(&ipv4_tcp_full(peer, ip, 443, src_port));
        }

        let mut on_stale = 0;
        while rx_stale.try_recv().is_ok() {
            on_stale += 1;
        }
        let mut on_live = 0;
        while rx_live.try_recv().is_ok() {
            on_live += 1;
        }
        assert_eq!(
            on_stale, 0,
            "a sender the patrol reported stale must take no share of the hash"
        );
        assert_eq!(
            on_live,
            usize::from(flows),
            "every flow must reach the sender that is still serving"
        );
    }

    #[tokio::test]
    async fn a_stale_sender_that_speaks_again_is_served_again() {
        // The other half of the net, and the reason the fix demotes instead
        // of evicting: a live client that simply had nothing to send for two
        // minutes is indistinguishable from a dead one by the application
        // counter alone. Convicting it took its route away for the rest of
        // its life (2026-08-02). Demotion has to be reversible on the very
        // next round that sees traffic.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 92);
        let peer = Ipv4Addr::new(1, 1, 1, 1);
        let (tx_quiet, mut rx_quiet) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let (tx_live, mut rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let act_quiet = Arc::new(AtomicU64::new(3));
        let act_live = Arc::new(AtomicU64::new(0));
        let quic_quiet = FakePeer::new();
        let quic_live = FakePeer::new();
        register_watched(&router, ip, &tx_quiet, &act_quiet, &quic_quiet);
        register_watched(&router, ip, &tx_live, &act_live, &quic_live);

        let mut state = HashMap::new();
        for _ in 1..=(PATROL_STALE_ROUNDS + 1) {
            quic_quiet.packets.fetch_add(1, Ordering::Relaxed);
            breathe(&act_live, &quic_live);
            router.routes.patrol_round(&mut state);
        }
        for src_port in 40000..40064u16 {
            router.dispatch(&ipv4_tcp_full(peer, ip, 443, src_port));
        }
        let mut while_stale = 0;
        while rx_quiet.try_recv().is_ok() {
            while_stale += 1;
        }
        assert_eq!(while_stale, 0, "precondition: demoted while app-silent");
        while rx_live.try_recv().is_ok() {}

        // One round in which it carries application traffic again.
        breathe(&act_quiet, &quic_quiet);
        breathe(&act_live, &quic_live);
        router.routes.patrol_round(&mut state);

        for src_port in 40000..40064u16 {
            router.dispatch(&ipv4_tcp_full(peer, ip, 443, src_port));
        }
        let mut after = 0;
        while rx_quiet.try_recv().is_ok() {
            after += 1;
        }
        assert!(
            after > 0,
            "a sender that speaks again must take its share of the hash back"
        );
    }

    #[tokio::test]
    async fn the_last_sender_left_is_served_even_while_it_reads_stale() {
        // Demotion must never be able to empty the serving set. The patrol
        // only ever visits shared slots, so it cannot mark a sole owner, but
        // a slot CAN fall back to one sender after its sibling departs while
        // the survivor still carries the flag from when the slot was shared.
        // Serving it anyway is what keeps that client routable instead of
        // turning every packet into a `no_route` drop.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 93);
        let peer = Ipv4Addr::new(1, 1, 1, 1);
        let (tx_quiet, mut rx_quiet) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let (tx_live, rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let act_quiet = Arc::new(AtomicU64::new(3));
        let act_live = Arc::new(AtomicU64::new(0));
        let quic_quiet = FakePeer::new();
        let quic_live = FakePeer::new();
        register_watched(&router, ip, &tx_quiet, &act_quiet, &quic_quiet);
        register_watched(&router, ip, &tx_live, &act_live, &quic_live);

        let mut state = HashMap::new();
        for _ in 1..=(PATROL_STALE_ROUNDS + 1) {
            quic_quiet.packets.fetch_add(1, Ordering::Relaxed);
            breathe(&act_live, &quic_live);
            router.routes.patrol_round(&mut state);
        }

        // The live sibling leaves; the demoted one is all that is left.
        drop(rx_live);
        router.unregister_if_owner(ip, &tx_live);

        for src_port in 40000..40016u16 {
            router.dispatch(&ipv4_tcp_full(peer, ip, 443, src_port));
        }
        let mut got = 0;
        while rx_quiet.try_recv().is_ok() {
            got += 1;
        }
        assert_eq!(
            got, 16,
            "the only sender left must serve, stale flag or not"
        );
    }

    #[tokio::test]
    async fn the_patrol_leaves_a_sole_owner_alone() {
        // A sender alone under its address owns nothing anyone else could
        // serve, so evicting it would only turn a recoverable route into
        // `no_route` drops. Only a shared slot can black-hole a flow.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 34);
        let (tx_only, _rx_only) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let quic_dead = FakePeer::new();
        quic_dead
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        register_watched(
            &router,
            ip,
            &tx_only,
            &Arc::new(AtomicU64::new(1)),
            &quic_dead,
        );

        let mut state = HashMap::new();
        for _ in 0..=PATROL_SILENT_ROUNDS {
            assert_eq!(
                router.routes.patrol_round(&mut state).evicted.total(),
                0,
                "a single-sender slot is never a patrol target"
            );
        }
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            1,
            "the sole owner keeps its route"
        );
    }

    #[tokio::test]
    async fn a_patrol_eviction_purges_the_learned_flows_so_they_repin_to_the_survivor() {
        // Removing the channel is only half the repair: a flow whose
        // first-writer-wins owner is gone stays pinned to it unless the
        // eviction purges the learned entry too. This is the mechanism that
        // black-holed a re-established flow 100 percent of the time.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 35);
        let peer = Ipv4Addr::new(93, 184, 216, 34);
        let (tx_dead, mut rx_dead) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_live, mut rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let quic_dead = FakePeer::new();
        register_watched(
            &router,
            ip,
            &tx_dead,
            &Arc::new(AtomicU64::new(1)),
            &quic_dead,
        );
        register_watched(
            &router,
            ip,
            &tx_live,
            &Arc::new(AtomicU64::new(1)),
            &FakePeer::new(),
        );
        let uplink = ipv4_tcp_full(ip, peer, 51000, 443);
        let downlink = ipv4_tcp_full(peer, ip, 443, 51000);
        router.note_uplink(&uplink, &tx_dead);

        router.dispatch(&downlink);
        assert!(
            rx_dead.try_recv().is_ok(),
            "pre-patrol: the flow's reply goes to its learned owner"
        );

        quic_dead
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut state = HashMap::new();
        assert_eq!(router.routes.patrol_round(&mut state).evicted.closed, 1);

        router.dispatch(&downlink);
        assert!(
            rx_live.try_recv().is_ok(),
            "post-patrol: the re-established flow must re-pin to the survivor"
        );
        assert!(
            rx_dead.try_recv().is_err(),
            "nothing more may reach the evicted sender"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_spawned_patrol_sweeps_both_address_families_on_its_interval() {
        // The wiring itself: one task per router, looping on its own
        // interval, visiting the v4 and the v6 table. A patrol that only
        // ever swept v4 would leave a dual-stack exit's v6 slots exactly as
        // unattended as before.
        let router = Arc::new(MultihopTunRouter::default());
        let ip = Ipv4Addr::new(10, 66, 0, 36);
        let ip6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x36);
        let (tx_dead, _rx_dead) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_live, _rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let quic_dead = FakePeer::new();
        quic_dead
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        for (tx, peer) in [(&tx_dead, quic_dead.clone()), (&tx_live, FakePeer::new())] {
            let activity = Arc::new(AtomicU64::new(1));
            router.register(ip, tx.clone());
            router.attach_liveness(ip, tx, activity.clone(), Some(peer.clone()));
            router.register_v6(ip6, tx.clone());
            router.attach_liveness_v6(ip6, tx, activity, Some(peer));
        }

        tokio::spawn(patrol_stale_downlinks(router.clone()));
        tokio::task::yield_now().await;
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            2,
            "nothing may be evicted before the first round"
        );

        tokio::time::advance(PATROL_INTERVAL + Duration::from_millis(1)).await;
        for _ in 0..16 {
            if router.routes.0.lock().get(&ip).unwrap().senders.len() == 1
                && router.routes_v6.0.lock().get(&ip6).unwrap().senders.len() == 1
            {
                break;
            }
            tokio::task::yield_now().await;
        }

        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            1,
            "the patrol must have swept the v4 slot"
        );
        assert_eq!(
            router.routes_v6.0.lock().get(&ip6).unwrap().senders.len(),
            1,
            "and the v6 slot on the same round"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn arm_takeover_recheck_evicts_dead_predecessor_after_the_window() {
        // End-to-end of the armed path: `arm_takeover_recheck` attaches the
        // successor's liveness, detects the takeover, and once the whole
        // silence window has elapsed evicts the frozen predecessor so its
        // flow re-pins. Time is paused so the window is deterministic.
        let router = Arc::new(MultihopTunRouter::default());
        let ip = Ipv4Addr::new(10, 66, 0, 166);
        let peer = Ipv4Addr::new(93, 184, 216, 34);
        let (tx_pred, mut rx_pred) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_succ, mut rx_succ) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let act_pred = Arc::new(AtomicU64::new(1)); // frozen
        let downlink = ipv4_tcp_full(peer, ip, 443, 51000);
        let uplink = ipv4_tcp_full(ip, peer, 51000, 443);

        router.register(ip, tx_pred.clone());
        router.attach_liveness(ip, &tx_pred, act_pred, None);
        router.note_uplink(&uplink, &tx_pred);

        // Successor registers, then arms the re-check (its own live counter).
        router.register(ip, tx_succ.clone());
        let succ_activity = Arc::new(AtomicU64::new(9));
        arm_takeover_recheck(&router, &tx_succ, ip, None, &succ_activity, None);
        // Let the spawned re-check task run up to its sleep so its timer is
        // registered before we advance the (paused) clock.
        tokio::task::yield_now().await;

        // Before the window elapses nothing is evicted: the flow still
        // black-holes into the predecessor.
        router.dispatch(&downlink);
        assert!(
            rx_pred.try_recv().is_ok(),
            "still owned by predecessor pre-window"
        );
        assert!(rx_succ.try_recv().is_err());

        // The early first look only marks: nobody is evicted by it.
        tokio::time::advance(TAKEOVER_FIRST_LOOK + Duration::from_millis(1)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            2,
            "the early look must not evict anybody"
        );

        // One round is deliberately not enough: silence only convicts on the
        // final look, which is what stops an app-idle live owner losing its
        // route to a single unlucky sample.
        tokio::time::advance(TAKEOVER_STALE_RECHECK + Duration::from_millis(1)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            2,
            "a single silent round must not evict anybody"
        );

        // Advance past the rest of the window and let the spawned re-check
        // run. Yield a few times so the current-thread runtime polls it.
        for _ in 1..TAKEOVER_STALE_ROUNDS {
            tokio::time::advance(TAKEOVER_STALE_RECHECK).await;
            for _ in 0..16 {
                if router.routes.0.lock().get(&ip).unwrap().senders.len() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }

        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            1,
            "the stale predecessor must have been evicted by the armed re-check"
        );
        router.dispatch(&downlink);
        assert!(
            rx_succ.try_recv().is_ok(),
            "after the window the flow must re-pin to the live successor"
        );
    }

    /// A transient TUN read error must NOT kill the single TUN reader:
    /// it is the downlink of every connected client (2026-06-11 prod
    /// incident: first EINTR-class error under ~800 Mbps load silently
    /// blackholed the whole exit until a service restart).
    #[derive(Clone)]
    struct FlakyTun {
        inner: warrenguard_transport_core::FakeTun,
        errors_left: Arc<std::sync::atomic::AtomicU32>,
    }

    impl warrenguard_transport_core::PacketDevice for FlakyTun {
        async fn recv(&self) -> std::io::Result<Vec<u8>> {
            let left = &self.errors_left;
            if left
                .fetch_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |n| n.checked_sub(1),
                )
                .is_ok()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "transient flaky read",
                ));
            }
            self.inner.recv().await
        }

        async fn send(&self, packet: &[u8]) -> std::io::Result<()> {
            self.inner.send(packet).await
        }

        fn try_recv(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.inner.try_recv()
        }
    }

    #[tokio::test]
    async fn tun_router_pump_survives_transient_read_errors() {
        let router = Arc::new(MultihopTunRouter::default());
        let ip = Ipv4Addr::new(10, 66, 0, 11);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip, tx);

        let tun = FlakyTun {
            inner: warrenguard_transport_core::FakeTun::new(),
            errors_left: Arc::new(std::sync::atomic::AtomicU32::new(3)),
        };
        tun.inner.inject_inbound(ipv4_packet_to(ip));
        let pump = tokio::spawn(pump_multihop_tun_router(tun.clone(), router));

        // The pump must absorb the 3 injected errors (3 x 5 ms pauses)
        // and still deliver the packet that follows them.
        let pkt = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("packet must arrive despite transient TUN errors")
            .expect("channel open");
        assert_eq!(dst_ipv4(&pkt), Some(ip));
        pump.abort();
    }

    #[tokio::test]
    async fn router_bonded_slot_retries_on_closed_sibling() {
        // One of two bonded channels dies (receiver dropped): dispatch
        // must prune it and deliver the packet via the survivor instead
        // of dropping it.
        let router = MultihopTunRouter::default();
        let ip = Ipv4Addr::new(10, 66, 0, 9);
        let (tx_dead, rx_dead) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx_live, mut rx_live) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip, tx_dead);
        router.register(ip, tx_live);
        drop(rx_dead);
        // Send across many flows: whichever hash to the dead channel
        // must be retried onto the survivor.
        for port in 0..8u16 {
            router.dispatch(&ipv4_tcp_packet(ip, 41_000 + port));
        }
        let mut received = 0;
        while rx_live.try_recv().is_ok() {
            received += 1;
        }
        assert_eq!(received, 8, "every packet must reach the survivor");
        assert_eq!(
            router.routes.0.lock().get(&ip).unwrap().senders.len(),
            1,
            "dead channel must be pruned"
        );
    }

    // ---- H2: session-creation (HPKE decap) rate-limit backstop ----

    #[test]
    fn token_bucket_limits_then_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(10.0, 2.0, t0);
        assert!(b.try_take(t0));
        assert!(b.try_take(t0));
        assert!(!b.try_take(t0), "third take with no refill must be denied");
        // After 1s at 10 tokens/s the bucket refills back to its capacity (2).
        let t1 = t0 + Duration::from_secs(1);
        assert!(b.try_take(t1));
        assert!(b.try_take(t1));
        assert!(!b.try_take(t1), "capacity caps the refill");
    }

    // ---- H1: exit allowlist gate ----

    fn allowlist_with(pubkeys: &[[u8; 32]]) -> AllowlistHandle {
        use std::collections::HashSet;
        let (handle, _rx) = AllowlistHandle::new();
        let set: HashSet<WarrenPubkey> = pubkeys
            .iter()
            .map(|b| WarrenPubkey::from_bytes(*b))
            .collect();
        handle.apply_snapshot(warrenguard_server::AllowlistSnapshot::from_legacy_set(
            1,
            set,
            warrenguard_config::unix_now(),
        ));
        handle
    }

    fn ip_request_pop(
        client_pubkey: Option<[u8; 32]>,
        pop_sig: Option<warrenguard_multihop::PopSignature>,
    ) -> WarrenControlMessage {
        WarrenControlMessage::IpRequest {
            wants_daita: false,
            prefer_ipv4: None,
            client_pubkey,
            wants_ipv6: false,
            pop_sig,
        }
    }

    const GATE_EXIT_ID: [u8; 16] = [0xAA; 16];
    const GATE_ENCAP: EncapsulatedKeyBytes = [0x5C; 32];

    #[test]
    fn allowlist_admits_permissive_mode_admits_everyone() {
        // No allowlist (bench / single-tenant) admits any client, even one
        // that asserts no pubkey and carries no PoP.
        let exit_id = ExitId::from_bytes(GATE_EXIT_ID);
        assert!(allowlist_admits(
            None,
            Some(&ip_request_pop(None, None)),
            &exit_id,
            &GATE_ENCAP
        ));
        assert!(allowlist_admits(None, None, &exit_id, &GATE_ENCAP));
    }

    #[test]
    fn allowlist_admits_strict_mode_requires_listed_pubkey_and_valid_pop() {
        // Security gate: strict mode admits ONLY an allowlisted pubkey
        // whose proof of possession verifies over this session's
        // (exit_id, encapsulated_key). Anything weaker reopens the
        // self-asserted-pubkey hole (anyone knowing an allowlisted
        // pubkey would get egress through the relay).
        let exit_id = ExitId::from_bytes(GATE_EXIT_ID);
        let account = SigningKey::from_bytes(&[0x11; 32]);
        let account_pubkey = account.verifying_key().to_bytes();
        let handle = allowlist_with(&[account_pubkey]);
        let valid_pop = warrenguard_multihop::sign_pop(&account, &exit_id, &GATE_ENCAP);

        assert!(
            allowlist_admits(
                Some(&handle),
                Some(&ip_request_pop(Some(account_pubkey), Some(valid_pop))),
                &exit_id,
                &GATE_ENCAP
            ),
            "an allowlisted pubkey with a valid PoP is admitted in strict mode"
        );
        assert!(
            !allowlist_admits(
                Some(&handle),
                Some(&ip_request_pop(Some(account_pubkey), None)),
                &exit_id,
                &GATE_ENCAP
            ),
            "an allowlisted pubkey WITHOUT a PoP is rejected (self-assertion is not authentication)"
        );
        let attacker = SigningKey::from_bytes(&[0x66; 32]);
        let forged_pop = warrenguard_multihop::sign_pop(&attacker, &exit_id, &GATE_ENCAP);
        assert!(
            !allowlist_admits(
                Some(&handle),
                Some(&ip_request_pop(Some(account_pubkey), Some(forged_pop))),
                &exit_id,
                &GATE_ENCAP
            ),
            "a PoP signed by a different key is rejected"
        );
        let other_encap: EncapsulatedKeyBytes = [0x5D; 32];
        assert!(
            !allowlist_admits(
                Some(&handle),
                Some(&ip_request_pop(Some(account_pubkey), Some(valid_pop))),
                &exit_id,
                &other_encap
            ),
            "a PoP replayed under a different session encapsulated_key is rejected"
        );
        let unlisted = SigningKey::from_bytes(&[0x22; 32]);
        let unlisted_pop = warrenguard_multihop::sign_pop(&unlisted, &exit_id, &GATE_ENCAP);
        assert!(
            !allowlist_admits(
                Some(&handle),
                Some(&ip_request_pop(
                    Some(unlisted.verifying_key().to_bytes()),
                    Some(unlisted_pop)
                )),
                &exit_id,
                &GATE_ENCAP
            ),
            "a valid PoP for a pubkey absent from the allowlist is rejected"
        );
        assert!(
            !allowlist_admits(
                Some(&handle),
                Some(&ip_request_pop(None, None)),
                &exit_id,
                &GATE_ENCAP
            ),
            "a client asserting no pubkey is rejected in strict mode"
        );
        assert!(
            !allowlist_admits(Some(&handle), None, &exit_id, &GATE_ENCAP),
            "a client with no control message is rejected in strict mode"
        );
    }

    #[test]
    fn classify_admission_distinguishes_ban_from_not_authorized() {
        use std::collections::HashMap;
        // The rejection site needs the ban-vs-renew distinction so the client
        // shows the right message. A revoked (CRL) pubkey with a valid PoP
        // classifies Banned; an allowlisted one Admitted; an absent one (valid
        // PoP, not listed, not on the CRL) NotAuthorized.
        let exit_id = ExitId::from_bytes(GATE_EXIT_ID);
        let account = SigningKey::from_bytes(&[0x11; 32]);
        let account_pubkey = account.verifying_key().to_bytes();
        let handle = allowlist_with(&[account_pubkey]);
        let valid_pop = warrenguard_multihop::sign_pop(&account, &exit_id, &GATE_ENCAP);
        let req = ip_request_pop(Some(account_pubkey), Some(valid_pop));

        assert_eq!(
            classify_admission(Some(&handle), Some(&req), &exit_id, &GATE_ENCAP),
            Admission::Admitted,
            "an allowlisted, non-revoked pubkey is admitted"
        );

        // Revoke it on the CRL with a specific product reason code: the same
        // request now classifies as a ban carrying that code, so the client
        // can specialize the suspension message.
        let mut coded: HashMap<WarrenPubkey, u8> = HashMap::new();
        coded.insert(WarrenPubkey::from_bytes(account_pubkey), 1);
        handle.apply_crl_revocations_coded(coded);
        assert_eq!(
            classify_admission(Some(&handle), Some(&req), &exit_id, &GATE_ENCAP),
            Admission::Banned(1),
            "a CRL-revoked pubkey classifies as Banned with its reason code, not a generic refusal"
        );

        // An unlisted pubkey (valid PoP, never on the CRL) is NotAuthorized:
        // a renew case, never conflated with a ban.
        let unlisted = SigningKey::from_bytes(&[0x22; 32]);
        let unlisted_pop = warrenguard_multihop::sign_pop(&unlisted, &exit_id, &GATE_ENCAP);
        assert_eq!(
            classify_admission(
                Some(&handle),
                Some(&ip_request_pop(
                    Some(unlisted.verifying_key().to_bytes()),
                    Some(unlisted_pop)
                )),
                &exit_id,
                &GATE_ENCAP
            ),
            Admission::NotAuthorized,
            "an absent pubkey is NotAuthorized (renew), never a ban"
        );
    }

    // ---- Dual-stack negotiation gating ----

    fn v4_alloc() -> Arc<Mutex<IpAllocator>> {
        v4_pool(24)
    }

    /// A tunnel address pool with the given prefix length. `/30` leaves the
    /// pool with a single assignable address, which is how the exhaustion
    /// path is reached without allocating thousands of leases.
    fn v4_pool(prefix_len: u8) -> Arc<Mutex<IpAllocator>> {
        Arc::new(Mutex::new(
            IpAllocator::new(
                Ipv4Addr::new(10, 66, 0, 0),
                prefix_len,
                Ipv4Addr::new(10, 66, 0, 1),
            )
            .expect("v4 pool builds"),
        ))
    }

    fn v6_alloc() -> Option<Arc<Mutex<IpAllocatorV6>>> {
        Some(Arc::new(Mutex::new(IpAllocatorV6::new(Ipv6Addr::new(
            0xfdcc, 0x000f, 0x0001, 0, 0, 0, 0, 0,
        )))))
    }

    struct RecordingRenewal(Mutex<Vec<Ipv4Addr>>);

    impl crate::ip_pool::AddressRenewal for RecordingRenewal {
        fn renew(&self, addr: Ipv4Addr) -> crate::ip_pool::RenewalFuture {
            self.0.lock().push(addr);
            Box::pin(async { true })
        }
    }

    #[tokio::test]
    async fn a_setup_renews_an_address_another_key_left_before_its_route_exists() {
        let pool = v4_pool(30);
        let renewal = Arc::new(RecordingRenewal(Mutex::new(Vec::new())));
        pool.lock().set_address_renewal(renewal.clone());
        let left = allocate_on_first_frame(&pool, None, 1, Some([0x11; 32]), false, None)
            .expect("first key")
            .assigned;
        assert!(crate::ip_pool::renew_before_routing(&pool, left).await);
        assert!(
            renewal.0.lock().is_empty(),
            "a never-held address owes nothing"
        );
        pool.lock().release(1);

        let spec = allocate_on_first_frame(&pool, None, 2, Some([0x22; 32]), false, None)
            .expect("another key");
        assert_eq!(spec.assigned, left);
        assert!(crate::ip_pool::renew_before_routing(&pool, spec.assigned).await);
        assert_eq!(*renewal.0.lock(), [left]);
        assert_eq!(pool.lock().renewed_draws(), 1);
        assert_eq!(pool.lock().young_draws(), 0);
    }

    #[test]
    fn wants_ipv6_against_v6_capable_exit_grants_a_dual_stack_ip_assign() {
        let spec = allocate_on_first_frame(
            &v4_alloc(),
            v6_alloc().as_ref(),
            1,
            Some([0x11; 32]),
            true,
            None,
        )
        .expect("allocation succeeds");
        assert!(
            spec.assigned_v6.is_some(),
            "wants_ipv6 against a v6-capable exit must allocate a v6"
        );
        match spec.into_control_message(None) {
            WarrenControlMessage::IpAssign {
                ipv6,
                gateway_ipv6,
                prefix_len_v6,
                ..
            } => {
                assert!(ipv6.is_some(), "IpAssign must carry the granted v6");
                assert_eq!(
                    gateway_ipv6,
                    Some(Ipv6Addr::new(0xfdcc, 0x000f, 0x0001, 0, 0, 0, 0, 1).octets()),
                    "gateway must be fdcc:f:1::1"
                );
                assert_eq!(prefix_len_v6, 64);
            }
            other => panic!("expected IpAssign, got {other:?}"),
        }
    }

    #[test]
    fn wants_ipv6_against_a_v4_only_exit_echoes_ipv6_none_not_silent() {
        // The capability echo: the client asked for v6 but the exit has no
        // v6 allocator -> the reply's `ipv6` is `None` (which the client
        // surfaces), the conn stays v4-only, and that is leak-safe.
        let no_v6: Option<Arc<Mutex<IpAllocatorV6>>> = None;
        let spec =
            allocate_on_first_frame(&v4_alloc(), no_v6.as_ref(), 1, Some([0x11; 32]), true, None)
                .expect("v4 still allocates");
        assert!(spec.assigned_v6.is_none(), "no v6 allocator -> no v6");
        match spec.into_control_message(None) {
            WarrenControlMessage::IpAssign { ipv6, .. } => {
                assert!(
                    ipv6.is_none(),
                    "an unservable v6 request must echo ipv6: None"
                );
            }
            other => panic!("expected IpAssign, got {other:?}"),
        }
    }

    #[test]
    fn no_wants_ipv6_never_triggers_a_v6_allocation() {
        // A v4-only request must NOT get a v6 even on a v6-capable exit: no
        // silent upgrade.
        let spec = allocate_on_first_frame(
            &v4_alloc(),
            v6_alloc().as_ref(),
            1,
            Some([0x11; 32]),
            false,
            None,
        )
        .expect("v4 allocates");
        assert!(
            spec.assigned_v6.is_none(),
            "a request with wants_ipv6=false must never allocate a v6"
        );
        match spec.into_control_message(None) {
            WarrenControlMessage::IpAssign { ipv6, .. } => assert!(ipv6.is_none()),
            other => panic!("expected IpAssign, got {other:?}"),
        }
    }

    // ---- Session-placement hints (two-live-sessions collision) ----

    #[test]
    fn fresh_hint_places_concurrent_same_key_sessions_on_distinct_ips_v4_and_v6() {
        // Two INDEPENDENT sessions of one wallet: the second declares
        // itself session-fresh (prefer_ipv4 = 0.0.0.0) and must get its own
        // v4 AND v6, so the downlink route keys never span two sessions.
        let v4 = v4_alloc();
        let v6 = v6_alloc();
        let s1 = allocate_on_first_frame(&v4, v6.as_ref(), 1, Some([0x11; 32]), true, None)
            .expect("session 1");
        let s2 = allocate_on_first_frame(
            &v4,
            v6.as_ref(),
            2,
            Some([0x11; 32]),
            true,
            Some([0, 0, 0, 0]),
        )
        .expect("session 2");
        assert_ne!(s2.assigned, s1.assigned, "v4 must be session-fresh");
        assert!(s1.assigned_v6.is_some() && s2.assigned_v6.is_some());
        assert_ne!(s2.assigned_v6, s1.assigned_v6, "v6 must be session-fresh");
    }

    #[test]
    fn join_hint_lands_on_the_named_sessions_ip_v4_and_v6() {
        // A bonded secondary names its session's v4; the v6 must follow the
        // JOINED session's interface ID (sibling projection), not the
        // wallet's sticky binding, which points at session 1.
        let v4 = v4_alloc();
        let v6 = v6_alloc();
        let s1 = allocate_on_first_frame(&v4, v6.as_ref(), 1, Some([0x11; 32]), true, None)
            .expect("session 1");
        let s2 = allocate_on_first_frame(
            &v4,
            v6.as_ref(),
            2,
            Some([0x11; 32]),
            true,
            Some([0, 0, 0, 0]),
        )
        .expect("session 2");
        let joined = allocate_on_first_frame(
            &v4,
            v6.as_ref(),
            3,
            Some([0x11; 32]),
            true,
            Some(s2.assigned.octets()),
        )
        .expect("session 2 secondary");
        assert_eq!(joined.assigned, s2.assigned);
        assert_eq!(
            joined.assigned_v6, s2.assigned_v6,
            "the v6 must follow the joined session, not the sticky binding"
        );
        assert_ne!(joined.assigned_v6, s1.assigned_v6);
    }

    /// Builds a minimal IPv6 packet (40-byte header) with the given dst.
    fn ipv6_packet_to(dst: Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60; // version 6
        p[24..40].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn dst_ipv6_parses_v6_and_rejects_non_v6() {
        let addr = Ipv6Addr::new(0xfdcc, 0x000f, 0x0001, 0, 0, 0, 0, 7);
        assert_eq!(dst_ipv6(&ipv6_packet_to(addr)), Some(addr));
        assert_eq!(
            dst_ipv6(&[0x45u8; 40]),
            None,
            "IPv4 must not parse as v6 even at 40 bytes"
        );
        assert_eq!(dst_ipv6(&[0x60u8; 20]), None, "too short must be None");
    }

    #[tokio::test]
    async fn router_dispatches_v6_and_v4_to_their_own_owners() {
        // Dual-stack regression: a v4 and a v6 route coexist; each family
        // dispatches only to its owner, and a v6 packet must never land in
        // a v4 channel (or vice-versa).
        let router = MultihopTunRouter::default();
        let ip4 = Ipv4Addr::new(10, 66, 0, 2);
        let ip6 = Ipv6Addr::new(0xfdcc, 0x000f, 0x0001, 0, 0, 0, 0, 2);
        let (tx4, mut rx4) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (tx6, mut rx6) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register(ip4, tx4);
        router.register_v6(ip6, tx6);

        router.dispatch(&ipv4_packet_to(ip4));
        router.dispatch(&ipv6_packet_to(ip6));
        router.dispatch(&ipv6_packet_to(Ipv6Addr::new(
            0xfdcc, 0x000f, 0x0001, 0, 0, 0, 0, 99,
        ))); // no route

        assert_eq!(dst_ipv4(&rx4.try_recv().unwrap()), Some(ip4));
        assert!(rx4.try_recv().is_err(), "v4 owner gets exactly its packet");
        assert_eq!(dst_ipv6(&rx6.try_recv().unwrap()), Some(ip6));
        assert!(rx6.try_recv().is_err(), "v6 owner gets exactly its packet");
    }

    #[tokio::test]
    async fn router_prunes_v6_route_when_receiver_dropped() {
        let router = MultihopTunRouter::default();
        let ip = Ipv6Addr::new(0xfdcc, 0x000f, 0x0001, 0, 0, 0, 0, 5);
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        router.register_v6(ip, tx);
        drop(rx);
        router.dispatch(&ipv6_packet_to(ip));
        assert!(
            router.routes_v6.0.lock().get(&ip).is_none(),
            "a closed-receiver v6 route must be pruned on dispatch"
        );
    }

    // ---- Anti-oracle close + sealed rejection detail ----

    use warrenguard_multihop::{ClientSession, try_decode_control};

    const ANTI_ORACLE_EXIT_IKM: [u8; 32] = [0x77; 32];

    /// The generation-1 classical IKM of the identity `[0x42; 32]`, computed
    /// with Python's `hmac` (HKDF-SHA256, empty salt).
    const GENERATION_1_X25519_IKM_HEX: &str =
        "305423624773af5fd956b13f116c86dfdfed637a6465a6b74a3242424cf74959";
    const ANTI_ORACLE_EXIT_ID: [u8; 16] = [0xAB; 16];

    struct TerminatingExit {
        addr: std::net::SocketAddr,
        sni: String,
        exit_pub: WarrenKemPublicKey,
        _endpoint: Endpoint,
        accept_task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TerminatingExit {
        fn drop(&mut self) {
            self.accept_task.abort();
        }
    }

    /// Loopback endpoint bound to `exit_key`, running the production accept
    /// loop (`terminate_connection`) over `ctx`. Every terminating-exit
    /// fixture below is this plus its own ctx builder chain and whatever
    /// descriptor material its clients need to seal a setup frame.
    struct ExitHarness {
        addr: std::net::SocketAddr,
        sni: String,
        endpoint: Endpoint,
        accept_task: tokio::task::JoinHandle<()>,
    }

    fn spawn_exit_accept_loop<T>(exit_key: &SigningKey, ctx: ExitTerminateCtx<T>) -> ExitHarness
    where
        T: PacketDevice + Clone + Send + Sync + 'static,
    {
        let provider = warrenguard_tls::default_crypto_provider();
        let server_cfg =
            warrenguard_tls::make_server_config(exit_key, provider, &[warrenguard_config::ALPN_H3])
                .expect("server config builds");
        let endpoint = Endpoint::server(server_cfg, (Ipv4Addr::LOCALHOST, 0).into())
            .expect("server endpoint binds");
        let addr = endpoint.local_addr().expect("local addr");
        let listen = endpoint.clone();
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = listen.accept().await {
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        terminate_connection(conn, SetupSource::AcceptFromConn, ctx).await;
                    }
                });
            }
        });
        ExitHarness {
            addr,
            sni: warrenguard_tls::name::encode(WarrenPubkey::from_bytes(
                *exit_key.verifying_key().as_bytes(),
            )),
            endpoint,
            accept_task,
        }
    }

    /// Spawn a real exit-side termination loop (the production
    /// `terminate_connection` path) with the given allowlist/allocator.
    fn spawn_terminating_exit(
        allowlist: Option<AllowlistHandle>,
        ip_allocator: Arc<Mutex<IpAllocator>>,
    ) -> TerminatingExit {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (privkey, exit_pub) =
            derive_x25519_keypair(&ANTI_ORACLE_EXIT_IKM).expect("x25519 keypair derives");
        let ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            ip_allocator,
            None,
            allowlist,
        );
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        TerminatingExit {
            addr,
            sni,
            exit_pub,
            _endpoint: endpoint,
            accept_task,
        }
    }

    /// Dial the exit, run the setup-stream round-trip with `request`, and
    /// return the sealed control reply (if any arrived) plus the
    /// connection's close error as observed by the peer (`None` when the
    /// exit kept the connection open, i.e. the client was admitted).
    /// Fake v7 admitter: admits (or denies) any presented token, returning a
    /// serial derived from the token bytes. No network; exercises the
    /// exit-side v7 admission branch in `process_setup_frame`.
    struct FakeMhAdmitter {
        deny: bool,
        rate: Option<RateOverride>,
    }

    impl SessionTokenAdmitter for FakeMhAdmitter {
        fn admit<'a>(
            &'a self,
            tokens: &'a [warrenguard_wire::SessionToken],
        ) -> warrenguard_server::BoxFuture<'a, warrenguard_server::TokenAdmission> {
            Box::pin(async move {
                if self.deny {
                    return warrenguard_server::TokenAdmission::Denied;
                }
                match tokens.first() {
                    Some(t) => {
                        let mut serial = [0u8; 32];
                        serial.copy_from_slice(&t.0[..32]);
                        warrenguard_server::TokenAdmission::Admit {
                            serial,
                            rate: self.rate,
                        }
                    }
                    None => warrenguard_server::TokenAdmission::Reject,
                }
            })
        }

        fn renew_live<'a>(
            &'a self,
            _live: &'a [[u8; 32]],
        ) -> warrenguard_server::BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    fn spawn_terminating_exit_v7(
        ip_allocator: Arc<Mutex<IpAllocator>>,
        admitter: Arc<dyn SessionTokenAdmitter>,
    ) -> TerminatingExit {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (privkey, exit_pub) =
            derive_x25519_keypair(&ANTI_ORACLE_EXIT_IKM).expect("x25519 keypair derives");
        // Strict allowlist mode (Some) would reject v6, but v7 admission is
        // gated by the token, not the allowlist: pass an allowlist to prove
        // the v7 path bypasses it.
        let ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            ip_allocator,
            None,
            Some(allowlist_with(&[[0x99; 32]])),
        )
        .with_token_admitter(Some(admitter));
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        TerminatingExit {
            addr,
            sni,
            exit_pub,
            _endpoint: endpoint,
            accept_task,
        }
    }

    fn a_session_token(fill: u8) -> warrenguard_wire::SessionToken {
        warrenguard_wire::SessionToken([fill; warrenguard_wire::SESSION_TOKEN_LEN])
    }

    fn spawn_terminating_exit_v7_with_registry() -> (TerminatingExit, Arc<MultihopSessionRegistry>)
    {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (privkey, exit_pub) =
            derive_x25519_keypair(&ANTI_ORACLE_EXIT_IKM).expect("x25519 keypair derives");
        let registry = MultihopSessionRegistry::new();
        let admitter = Arc::new(FakeMhAdmitter {
            deny: false,
            rate: None,
        }) as Arc<dyn SessionTokenAdmitter>;
        let ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_session_registry(registry.clone())
        .with_token_admitter(Some(admitter));
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        (
            TerminatingExit {
                addr,
                sni,
                exit_pub,
                _endpoint: endpoint,
                accept_task,
            },
            registry,
        )
    }

    fn v7_request(fill: u8, prefer_ipv4: Option<[u8; 4]>) -> WarrenControlMessage {
        WarrenControlMessage::IpRequestV7Detailed {
            prefer_ipv4,
            wants_ipv6: false,
            session_tokens: vec![a_session_token(fill)],
            wants_daita: false,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_second_session_on_a_live_serial_is_refused_so_it_moves_to_its_next_token() {
        // Two devices of one wallet hold the same batch, and the same exit
        // merged the second into the first's session: one rate budget, one
        // lease, and a lease refresh asked of one device only.
        let (exit, _registry) = spawn_terminating_exit_v7_with_registry();
        let fresh = Some([0, 0, 0, 0]);
        let (_first, _) = client_setup_admitted(&exit, v7_request(0x31, fresh)).await;

        let (detail, close) = client_setup_roundtrip(&exit, |_| v7_request(0x31, fresh)).await;

        assert_eq!(
            detail,
            Some(WarrenControlMessage::TokenRejected {
                reason_code: warrenguard_multihop::TokenRejectCode::SerialInUse.code()
            })
        );
        assert_opaque_close(close);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_naming_its_sessions_address_joins_the_live_serial() {
        let (exit, _registry) = spawn_terminating_exit_v7_with_registry();
        let (_first, ip) = client_setup_admitted(&exit, v7_request(0x32, Some([0, 0, 0, 0]))).await;

        let (_leg, joined) = client_setup_admitted(&exit, v7_request(0x32, Some(ip))).await;

        assert_eq!(
            joined, ip,
            "a bonded leg or a redial shares its session's address"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_naming_another_address_on_a_live_serial_is_refused() {
        let (exit, _registry) = spawn_terminating_exit_v7_with_registry();
        let (_first, _) = client_setup_admitted(&exit, v7_request(0x33, Some([0, 0, 0, 0]))).await;

        let (detail, _close) =
            client_setup_roundtrip(&exit, |_| v7_request(0x33, Some([10, 66, 0, 250]))).await;

        assert_eq!(
            detail,
            Some(WarrenControlMessage::TokenRejected {
                reason_code: warrenguard_multihop::TokenRejectCode::SerialInUse.code()
            }),
            "an address this session does not hold names another session"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fresh_session_on_a_serial_nobody_holds_is_admitted() {
        let (exit, registry) = spawn_terminating_exit_v7_with_registry();
        let (first, _) = client_setup_admitted(&exit, v7_request(0x34, Some([0, 0, 0, 0]))).await;
        drop(first);
        let mut serial = [0u8; 32];
        serial.copy_from_slice(&a_session_token(0x34).0[..32]);
        for _ in 0..200 {
            if !registry.is_token_serial_live(&serial) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !registry.is_token_serial_live(&serial),
            "the first session ended"
        );

        let (_next, _) = client_setup_admitted(&exit, v7_request(0x34, Some([0, 0, 0, 0]))).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn v7_ip_request_with_a_valid_token_is_admitted_bypassing_the_allowlist() {
        let admitter = Arc::new(FakeMhAdmitter {
            deny: false,
            rate: None,
        }) as Arc<dyn SessionTokenAdmitter>;
        let exit = spawn_terminating_exit_v7(v4_alloc(), admitter);
        let before = crate::metrics::admission_snapshot().count(SetupAdmission::TokenAdmitted);
        let (detail, _close) = client_setup_roundtrip(&exit, |s| {
            s.build_ip_request_v7(vec![a_session_token(0xAB)], None, false, false)
        })
        .await;
        assert!(
            crate::metrics::admission_snapshot().count(SetupAdmission::TokenAdmitted) > before,
            "a token admission is counted as one"
        );
        match detail {
            Some(WarrenControlMessage::IpAssign { ipv4, .. }) => {
                assert_eq!(
                    ipv4[0], 10,
                    "a v7-admitted client must get a 10.66 tunnel IP"
                );
                assert_eq!(ipv4[1], 66);
            }
            other => panic!("expected an IpAssign for a valid v7 token, got {other:?}"),
        }
    }

    /// A v7 admitter that performs the REAL offline blind-RSA verification
    /// (RFC 9578) against a fixed test issuer, exactly as a production exit's
    /// admitter does before spending the serial. Proves the exit admits a
    /// genuinely-valid Privacy Pass token, not just a fake stub.
    struct RealVerifyAdmitter {
        issuer: warrenguard_token::IssuerPublicKey,
    }
    impl SessionTokenAdmitter for RealVerifyAdmitter {
        fn admit<'a>(
            &'a self,
            tokens: &'a [warrenguard_wire::SessionToken],
        ) -> warrenguard_server::BoxFuture<'a, warrenguard_server::TokenAdmission> {
            Box::pin(async move {
                for t in tokens {
                    if let Ok(token) = warrenguard_token::Token::parse(&t.0)
                        && self.issuer.verify_token(&token).is_ok()
                    {
                        return warrenguard_server::TokenAdmission::Admit {
                            serial: *token.serial().as_bytes(),
                            rate: None,
                        };
                    }
                }
                warrenguard_server::TokenAdmission::Reject
            })
        }
        fn renew_live<'a>(
            &'a self,
            _live: &'a [[u8; 32]],
        ) -> warrenguard_server::BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn v7_ip_request_with_a_real_blind_rsa_token_is_admitted() {
        use rand_v10::SeedableRng;
        // Fixed test issuer (no live API / wallet): mint a real token the SAME
        // way the TS EdgeConnect client does (blind -> sign -> finalize), then
        // prove the REAL exit termination admits it and assigns a tunnel IP.
        let mut rng = rand_v10::rngs::StdRng::seed_from_u64(0xED9E_5EED);
        let sk = warrenguard_token::IssuerSecretKey::generate(&mut rng).expect("issuer key");
        let pk = sk.public_key();
        let challenge = warrenguard_token::TokenChallenge::for_epoch(
            "issuer.warren.test",
            "warren/token/epoch",
            7,
        )
        .expect("challenge");
        let (req, state) = pk.blind_token(&mut rng, &challenge).expect("blind");
        let blind_sig = sk.blind_sign(&req).expect("blind sign");
        let token = pk.finalize_token(state, &blind_sig).expect("finalize");
        let session_token = warrenguard_wire::SessionToken(token.serialize());

        let admitter = Arc::new(RealVerifyAdmitter { issuer: pk }) as Arc<dyn SessionTokenAdmitter>;
        let exit = spawn_terminating_exit_v7(v4_alloc(), admitter);
        let (detail, _close) = client_setup_roundtrip(&exit, |s| {
            s.build_ip_request_v7(vec![session_token], None, false, false)
        })
        .await;
        match detail {
            Some(WarrenControlMessage::IpAssign { ipv4, .. }) => {
                assert_eq!(
                    ipv4[0], 10,
                    "a real-token v7 client must get a 10.66 tunnel IP"
                );
                assert_eq!(ipv4[1], 66);
            }
            other => panic!("expected an IpAssign for a real blind-RSA token, got {other:?}"),
        }
    }

    /// Session gate that admits up to `max` distinct sessions and answers
    /// `refusal` past that, counting every question it is asked.
    struct CountingWalletGate {
        max: usize,
        refusal: WalletAdmission,
        delay: Duration,
        seen: parking_lot::Mutex<Vec<WalletSession>>,
    }

    impl CountingWalletGate {
        fn new(max: usize, refusal: WalletAdmission) -> Arc<Self> {
            Self::slow(max, refusal, Duration::ZERO)
        }

        fn slow(max: usize, refusal: WalletAdmission, delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                max,
                refusal,
                delay,
                seen: parking_lot::Mutex::new(Vec::new()),
            })
        }

        fn questions(&self) -> usize {
            self.seen.lock().len()
        }
    }

    impl WalletSessionGate for CountingWalletGate {
        fn open<'a>(
            &'a self,
            session: &'a WalletSession,
        ) -> warrenguard_server::BoxFuture<'a, WalletAdmission> {
            Box::pin(async move {
                tokio::time::sleep(self.delay).await;
                let mut seen = self.seen.lock();
                let admitted_before = seen
                    .iter()
                    .map(WalletSession::id)
                    .filter(|id| *id != session.id())
                    .collect::<std::collections::HashSet<_>>()
                    .len();
                seen.push(*session);
                if admitted_before < self.max {
                    WalletAdmission::Admit
                } else {
                    self.refusal
                }
            })
        }
    }

    fn spawn_terminating_exit_with_wallet_gate(
        gate: Arc<dyn WalletSessionGate>,
    ) -> (TerminatingExit, Arc<MultihopSessionRegistry>) {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (privkey, exit_pub) =
            derive_x25519_keypair(&ANTI_ORACLE_EXIT_IKM).expect("x25519 keypair derives");
        let registry = MultihopSessionRegistry::new();
        let ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_session_registry(registry.clone())
        .with_wallet_session_gate(Some(gate));
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        (
            TerminatingExit {
                addr,
                sni,
                exit_pub,
                _endpoint: endpoint,
                accept_task,
            },
            registry,
        )
    }

    fn wallet_request(prefer_ipv4: Option<[u8; 4]>) -> WarrenControlMessage {
        WarrenControlMessage::IpRequest {
            prefer_ipv4,
            client_pubkey: Some([0x5A; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_wallet_session_past_the_gate_limit_is_refused_with_the_device_limit_detail() {
        let gate = CountingWalletGate::new(2, WalletAdmission::DeviceLimit);
        let (exit, registry) = spawn_terminating_exit_with_wallet_gate(gate.clone());
        let before = crate::metrics::admission_snapshot();
        let fresh = Some([0, 0, 0, 0]);
        let (_c1, _) = client_setup_admitted(&exit, wallet_request(fresh)).await;
        let (_c2, _) = client_setup_admitted(&exit, wallet_request(fresh)).await;

        let (detail, close) = client_setup_roundtrip(&exit, |_| wallet_request(fresh)).await;

        assert_eq!(
            detail,
            Some(WarrenControlMessage::RejectedDeviceLimit),
            "the third session of a wallet capped at two must learn the device limit"
        );
        match close {
            Some(quinn::ConnectionError::ApplicationClosed(ac)) => assert_eq!(
                u64::from(ac.error_code),
                u64::from(WARREN_MH_REJECTED),
                "ANTI-ORACLE: the relay sees the single opaque close"
            ),
            other => panic!("expected the opaque application close, got {other:?}"),
        }
        assert_eq!(
            registry.live_wallet_sessions().len(),
            2,
            "a refused session holds nothing the deployer must renew"
        );
        assert_eq!(
            registry.wallet.tracked_conns(),
            2,
            "the refused connection leaves no entry behind"
        );
        let after = crate::metrics::admission_snapshot();
        assert!(
            after.count(SetupAdmission::WalletAdmitted)
                >= before.count(SetupAdmission::WalletAdmitted) + 2
        );
        assert!(
            after.count(SetupAdmission::WalletDeviceLimit)
                > before.count(SetupAdmission::WalletDeviceLimit),
            "the refusal is counted as a device limit"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connections_joining_a_session_whose_admission_is_pending_ask_under_one_id() {
        // After an exit restart a bonded client redials all its connections
        // at once, and connections of one key without a hint share an
        // address: each asks the gate while the first answer is pending, and
        // the gate must see one session, not several.
        let gate =
            CountingWalletGate::slow(1, WalletAdmission::DeviceLimit, Duration::from_millis(300));
        let (exit, registry) = spawn_terminating_exit_with_wallet_gate(gate.clone());

        let ((_a, ip_a), (_b, ip_b)) = tokio::join!(
            client_setup_admitted(&exit, wallet_request(None)),
            client_setup_admitted(&exit, wallet_request(None)),
        );

        assert_eq!(
            ip_a, ip_b,
            "hint-less connections of one key share an address"
        );
        let ids: std::collections::HashSet<_> = gate.seen.lock().iter().map(|s| *s.id()).collect();
        assert_eq!(ids.len(), 1, "every question names the same session");
        assert_eq!(registry.live_wallet_sessions().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_joining_an_admitted_wallet_session_is_served_without_asking_the_gate() {
        let gate = CountingWalletGate::new(1, WalletAdmission::DeviceLimit);
        let (exit, registry) = spawn_terminating_exit_with_wallet_gate(gate.clone());
        let (_primary, ip) = client_setup_admitted(&exit, wallet_request(Some([0, 0, 0, 0]))).await;

        let (_secondary, joined) = client_setup_admitted(&exit, wallet_request(Some(ip))).await;

        assert_eq!(
            joined, ip,
            "a bonded secondary lands on its session's address"
        );
        assert_eq!(gate.questions(), 1, "one session, one question to the gate");
        assert_eq!(registry.live_wallet_sessions().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_retired_answer_refuses_with_the_device_limit_detail_and_counts_as_retired() {
        let gate = CountingWalletGate::new(0, WalletAdmission::Retired);
        let (exit, _registry) = spawn_terminating_exit_with_wallet_gate(gate);
        let before = crate::metrics::admission_snapshot().count(SetupAdmission::WalletRetired);

        let (detail, _) = client_setup_roundtrip(&exit, |_| wallet_request(None)).await;

        assert_eq!(detail, Some(WarrenControlMessage::RejectedDeviceLimit));
        assert!(
            crate::metrics::admission_snapshot().count(SetupAdmission::WalletRetired) > before,
            "a retirement refusal is counted apart from the device limit"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_end_of_an_admitted_wallet_session_is_reported_once_its_last_connection_closes() {
        let gate = CountingWalletGate::new(1, WalletAdmission::DeviceLimit);
        let (exit, registry) = spawn_terminating_exit_with_wallet_gate(gate.clone());
        let (ended_tx, mut ended_rx) = tokio::sync::mpsc::unbounded_channel();
        assert!(registry.set_wallet_session_end_observer(Box::new(move |s| {
            let _ = ended_tx.send(s);
        })));
        assert!(
            !registry.set_wallet_session_end_observer(Box::new(|_| {})),
            "the first observer wired is kept"
        );
        let (client, _) = client_setup_admitted(&exit, wallet_request(Some([0, 0, 0, 0]))).await;
        let admitted = registry.live_wallet_sessions();

        client._conn.close(0u32.into(), b"");
        drop(client);
        let ended = tokio::time::timeout(Duration::from_secs(5), ended_rx.recv())
            .await
            .expect("the end is reported")
            .expect("observer channel open");

        assert_eq!(
            vec![ended],
            admitted,
            "the session the gate admitted is the one released"
        );
        assert!(registry.live_wallet_sessions().is_empty());
        assert_eq!(ended.pubkey(), &[0x5A; 32]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn v7_ip_request_with_a_denied_token_is_rejected() {
        let admitter = Arc::new(FakeMhAdmitter {
            deny: true,
            rate: None,
        }) as Arc<dyn SessionTokenAdmitter>;
        let exit = spawn_terminating_exit_v7(v4_alloc(), admitter);
        let before = crate::metrics::admission_snapshot().count(SetupAdmission::TokenRefused);
        let (detail, _close) = client_setup_roundtrip(&exit, |s| {
            s.build_ip_request_v7(vec![a_session_token(0x11)], None, false, false)
        })
        .await;
        assert!(
            crate::metrics::admission_snapshot().count(SetupAdmission::TokenRefused) > before,
            "a token refusal is counted as one"
        );
        assert!(
            matches!(detail, Some(WarrenControlMessage::Rejected)),
            "a denied v7 token must yield a sealed Rejected, got {detail:?}"
        );
    }

    /// Admitter that answers every token with one fixed refusal.
    struct RefusingMhAdmitter(warrenguard_server::TokenAdmission);

    impl SessionTokenAdmitter for RefusingMhAdmitter {
        fn admit<'a>(
            &'a self,
            _tokens: &'a [warrenguard_wire::SessionToken],
        ) -> warrenguard_server::BoxFuture<'a, warrenguard_server::TokenAdmission> {
            Box::pin(async move { self.0.clone() })
        }

        fn renew_live<'a>(
            &'a self,
            _live: &'a [[u8; 32]],
        ) -> warrenguard_server::BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    fn detailed_request(token: warrenguard_wire::SessionToken) -> WarrenControlMessage {
        WarrenControlMessage::IpRequestV7Detailed {
            prefer_ipv4: None,
            wants_ipv6: false,
            session_tokens: vec![token],
            wants_daita: false,
        }
    }

    fn assert_opaque_close(close: Option<quinn::ConnectionError>) {
        match close {
            Some(quinn::ConnectionError::ApplicationClosed(ac)) => assert_eq!(
                u64::from(ac.error_code),
                u64::from(WARREN_MH_REJECTED),
                "ANTI-ORACLE: the relay sees the single opaque close"
            ),
            other => panic!("expected the opaque application close, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_detailed_request_whose_serial_is_in_use_learns_it_under_the_opaque_close() {
        let admitter = Arc::new(RefusingMhAdmitter(
            warrenguard_server::TokenAdmission::SerialInUse,
        )) as Arc<dyn SessionTokenAdmitter>;
        let exit = spawn_terminating_exit_v7(v4_alloc(), admitter);

        let (detail, close) =
            client_setup_roundtrip(&exit, |_| detailed_request(a_session_token(0x21))).await;

        assert_eq!(
            detail,
            Some(WarrenControlMessage::TokenRejected {
                reason_code: warrenguard_multihop::TokenRejectCode::SerialInUse.code()
            }),
            "a client that asked why must learn that another device holds the serial"
        );
        assert_opaque_close(close);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_detailed_request_whose_token_is_refused_otherwise_learns_an_unspecified_refusal() {
        for verdict in [
            warrenguard_server::TokenAdmission::Reject,
            warrenguard_server::TokenAdmission::Denied,
        ] {
            let admitter =
                Arc::new(RefusingMhAdmitter(verdict.clone())) as Arc<dyn SessionTokenAdmitter>;
            let exit = spawn_terminating_exit_v7(v4_alloc(), admitter);

            let (detail, close) =
                client_setup_roundtrip(&exit, |_| detailed_request(a_session_token(0x22))).await;

            assert_eq!(
                detail,
                Some(WarrenControlMessage::TokenRejected {
                    reason_code: warrenguard_multihop::TokenRejectCode::Unspecified.code()
                }),
                "{verdict:?} is no serial in use"
            );
            assert_opaque_close(close);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_plain_v7_request_whose_serial_is_in_use_keeps_the_rejected_deployed_clients_read() {
        let admitter = Arc::new(RefusingMhAdmitter(
            warrenguard_server::TokenAdmission::SerialInUse,
        )) as Arc<dyn SessionTokenAdmitter>;
        let exit = spawn_terminating_exit_v7(v4_alloc(), admitter);

        let (detail, close) = client_setup_roundtrip(&exit, |s| {
            s.build_ip_request_v7(vec![a_session_token(0x23)], None, false, false)
        })
        .await;

        assert_eq!(
            detail,
            Some(WarrenControlMessage::Rejected),
            "a deployed client cannot decode TokenRejected and would present the same token again"
        );
        assert_opaque_close(close);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_detailed_request_with_a_valid_token_is_admitted_like_a_plain_one() {
        let admitter = Arc::new(FakeMhAdmitter {
            deny: false,
            rate: None,
        }) as Arc<dyn SessionTokenAdmitter>;
        let exit = spawn_terminating_exit_v7(v4_alloc(), admitter);

        let (detail, _close) =
            client_setup_roundtrip(&exit, |_| detailed_request(a_session_token(0x24))).await;

        assert!(
            matches!(detail, Some(WarrenControlMessage::IpAssign { .. })),
            "expected an IpAssign, got {detail:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_session_the_pool_cannot_address_is_refused_not_served() {
        // The rx pump's inner-source anti-spoof gate compares against the
        // address assigned at setup. A session that never got one would leave
        // that gate with nothing to compare, so an exhausted pool must refuse
        // the connection rather than serve it. Every other way of ending up
        // without an address is ruled out by the types.
        let pool = v4_pool(30);
        pool.lock()
            .allocate(0xDEAD)
            .expect("the /30 pool has one assignable address");
        let exit = spawn_terminating_exit(None, pool);
        let (detail, close) = client_setup_roundtrip(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        assert!(
            close.is_some(),
            "a session with no assigned address must be closed, not served with a disarmed \
             anti-spoof gate (reply was {detail:?})"
        );
        assert!(
            matches!(detail, Some(WarrenControlMessage::IpExhausted)),
            "an exhausted pool must seal the IpExhausted detail, got {detail:?}"
        );
    }

    async fn client_setup_roundtrip(
        exit: &TerminatingExit,
        build_request: impl FnOnce(&ClientSession) -> WarrenControlMessage,
    ) -> (Option<WarrenControlMessage>, Option<quinn::ConnectionError>) {
        let provider = warrenguard_tls::default_crypto_provider();
        let cfg = warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
            .expect("client config builds");
        let mut endpoint =
            Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client endpoint binds");
        endpoint.set_default_client_config(cfg);
        let conn = endpoint
            .connect(exit.addr, &exit.sni)
            .expect("connect")
            .await
            .expect("handshake");
        let exit_id = ExitId::from_bytes(ANTI_ORACLE_EXIT_ID);
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let session = ClientSession::new(&exit.exit_pub, exit_id, &mut rng).expect("HPKE setup");
        let request = build_request(&session);
        let plaintext = encode_control(&request).expect("encode request");
        let frame = session.seal(&plaintext, 0, 0).expect("seal setup frame");
        let bytes = encode_frame(&frame).expect("encode setup frame");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(&bytes).await.expect("write setup");
        let _ = send.finish();
        let detail = match tokio::time::timeout(
            Duration::from_secs(5),
            recv.read_to_end(MAX_MULTIHOP_SETUP_FRAME_BYTES),
        )
        .await
        {
            Ok(Ok(reply)) if !reply.is_empty() => decode_frame(&reply)
                .ok()
                .and_then(|f| session.open_response(&f).ok())
                .and_then(|p| try_decode_control(&p).ok().flatten()),
            _ => None,
        };
        let close = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .ok();
        (detail, close)
    }

    /// An admitted client whose QUIC connection is deliberately kept
    /// alive, so several concurrent sessions can coexist on one exit.
    struct LiveClient {
        _endpoint: Endpoint,
        _conn: quinn::Connection,
    }

    /// Like [`client_setup_roundtrip`] but expects admission and keeps the
    /// connection (and its allocation) alive for the caller.
    async fn client_setup_admitted(
        exit: &TerminatingExit,
        request: WarrenControlMessage,
    ) -> (LiveClient, [u8; 4]) {
        let provider = warrenguard_tls::default_crypto_provider();
        let cfg = warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
            .expect("client config builds");
        let mut endpoint =
            Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client endpoint binds");
        endpoint.set_default_client_config(cfg);
        let conn = endpoint
            .connect(exit.addr, &exit.sni)
            .expect("connect")
            .await
            .expect("handshake");
        let exit_id = ExitId::from_bytes(ANTI_ORACLE_EXIT_ID);
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let session = ClientSession::new(&exit.exit_pub, exit_id, &mut rng).expect("HPKE setup");
        let plaintext = encode_control(&request).expect("encode request");
        let frame = session.seal(&plaintext, 0, 0).expect("seal setup frame");
        let bytes = encode_frame(&frame).expect("encode setup frame");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(&bytes).await.expect("write setup");
        let _ = send.finish();
        let reply = tokio::time::timeout(
            Duration::from_secs(5),
            recv.read_to_end(MAX_MULTIHOP_SETUP_FRAME_BYTES),
        )
        .await
        .expect("setup reply within deadline")
        .expect("setup reply readable");
        let detail = decode_frame(&reply)
            .ok()
            .and_then(|f| session.open_response(&f).ok())
            .and_then(|p| try_decode_control(&p).ok().flatten());
        match detail {
            Some(WarrenControlMessage::IpAssign { ipv4, .. }) => (
                LiveClient {
                    _endpoint: endpoint,
                    _conn: conn,
                },
                ipv4,
            ),
            other => panic!("expected an IpAssign, got {other:?}"),
        }
    }

    /// Records, at each renewal, whether the address already had a route,
    /// and answers `renews`.
    struct RouteAtRenewal {
        router: Arc<MultihopTunRouter>,
        seen: Mutex<Vec<bool>>,
        renews: bool,
    }

    impl crate::ip_pool::AddressRenewal for RouteAtRenewal {
        fn renew(&self, addr: Ipv4Addr) -> crate::ip_pool::RenewalFuture {
            self.seen
                .lock()
                .push(self.router.active_ipv4s().contains(&addr));
            let renews = self.renews;
            Box::pin(async move { renews })
        }
    }

    /// A one-host exit whose host a first key left, the renewal answering
    /// `renews`, and the probe.
    async fn exit_with_a_young_draw_left(
        renews: bool,
    ) -> (
        TerminatingExit,
        Arc<RouteAtRenewal>,
        Arc<Mutex<IpAllocator>>,
        [u8; 4],
    ) {
        let pool = v4_pool(30);
        pool.lock().set_reuse_age(Duration::from_secs(3600));
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (privkey, exit_pub) =
            derive_x25519_keypair(&ANTI_ORACLE_EXIT_IKM).expect("x25519 keypair derives");
        let ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            Arc::clone(&pool),
            None,
            None,
        );
        let probe = Arc::new(RouteAtRenewal {
            router: Arc::clone(&ctx.router),
            seen: Mutex::new(Vec::new()),
            renews,
        });
        pool.lock().set_address_renewal(probe.clone());
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        let exit = TerminatingExit {
            addr,
            sni,
            exit_pub,
            _endpoint: endpoint,
            accept_task,
        };
        let (first, left) = client_setup_admitted(&exit, keyed_request([0x11; 32])).await;
        drop(first);
        tokio::time::timeout(Duration::from_secs(10), async {
            while pool.lock().used_count() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the first key's address is released");
        (exit, probe, pool, left)
    }

    fn keyed_request(wallet: [u8; 32]) -> WarrenControlMessage {
        WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some(wallet),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_young_draw_is_renewed_before_the_new_key_s_route_exists() {
        let (exit, probe, _pool, left) = exit_with_a_young_draw_left(true).await;
        let (_second, drawn) = client_setup_admitted(&exit, keyed_request([0x22; 32])).await;
        assert_eq!(drawn, left, "the only host, drawn young for another key");
        assert_eq!(
            *probe.seen.lock(),
            [false],
            "a route registered before the renewal delivers the previous holder's flows"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_young_draw_whose_renewal_fails_is_refused_and_never_routed() {
        let (exit, probe, pool, left) = exit_with_a_young_draw_left(false).await;
        let (detail, _close) = client_setup_roundtrip(&exit, |_| keyed_request([0x22; 32])).await;
        assert_eq!(
            detail,
            Some(WarrenControlMessage::IpExhausted),
            "an address still carrying its previous holder's flows is not served"
        );
        assert_eq!(*probe.seen.lock(), [false]);
        assert!(
            probe.router.active_ipv4s().is_empty(),
            "no route to an address whose renewal failed"
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            while pool.lock().used_count() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the refused setup hands the address back");
        assert!(
            pool.lock().renewal_step(Ipv4Addr::from(left)).is_some(),
            "and the renewal stays owed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_session_fresh_hint_isolates_concurrent_same_wallet_sessions() {
        // End-to-end through the real termination loop: one wallet, several
        // LIVE connections. A hint-capable second session gets its own
        // inner IP, its joining secondary lands on it, and a hint-less
        // (deployed) client still shares the incumbent's sticky IP.
        let exit = spawn_terminating_exit(None, v4_alloc());
        let wallet = [0x5A; 32];
        let ip_request = |prefer_ipv4| WarrenControlMessage::IpRequest {
            prefer_ipv4,
            client_pubkey: Some(wallet),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let (_c1, ip1) = client_setup_admitted(&exit, ip_request(None)).await;
        let (_c2, ip2) = client_setup_admitted(&exit, ip_request(Some([0, 0, 0, 0]))).await;
        assert_ne!(
            ip2, ip1,
            "a session-fresh second session must not share the incumbent's live IP"
        );
        let (_c3, ip3) = client_setup_admitted(&exit, ip_request(Some(ip2))).await;
        assert_eq!(
            ip3, ip2,
            "a joining connection lands on the session it names"
        );
        let (_c4, ip4) = client_setup_admitted(&exit, ip_request(None)).await;
        assert_eq!(
            ip4, ip1,
            "a hint-less (deployed) client keeps the historical sharing with the sticky incumbent"
        );
    }

    #[cfg(feature = "pq-hpke")]
    struct TerminatingExitPq {
        addr: std::net::SocketAddr,
        sni: String,
        exit_x25519_pub: [u8; 32],
        mlkem_ek: Vec<u8>,
        _endpoint: Endpoint,
        accept_task: tokio::task::JoinHandle<()>,
    }

    #[cfg(feature = "pq-hpke")]
    impl Drop for TerminatingExitPq {
        fn drop(&mut self) {
            self.accept_task.abort();
        }
    }

    /// Spawn a real PQ-capable exit termination loop (identity-bound X-Wing
    /// recipient attached), returning the descriptor material a client needs to
    /// seal a `/v2` setup frame to it.
    #[cfg(feature = "pq-hpke")]
    fn spawn_terminating_exit_pq(
        allowlist: Option<AllowlistHandle>,
        ip_allocator: Arc<Mutex<IpAllocator>>,
    ) -> TerminatingExitPq {
        spawn_terminating_exit_pq_at_floor(allowlist, ip_allocator, KemSuite::Dhkem)
    }

    #[cfg(feature = "pq-hpke")]
    fn spawn_terminating_exit_pq_at_floor(
        allowlist: Option<AllowlistHandle>,
        ip_allocator: Arc<Mutex<IpAllocator>>,
        min_seal_suite: KemSuite,
    ) -> TerminatingExitPq {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        // Identity-bound: the published x25519 pubkey and the X-Wing secret's
        // x25519 half derive from the SAME identity, so the client sealing to the
        // descriptor and the exit decapsulating agree on the hybrid secret.
        let x25519_ikm = derive_x25519_ikm_from_ed25519(&exit_key);
        let (privkey, exit_pub) = derive_x25519_keypair(&x25519_ikm).expect("x25519 keypair");
        let (xwing_secret, mlkem_ek) =
            derive_exit_xwing_from_identity(&exit_key).expect("xwing derive");
        let ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            ip_allocator,
            None,
            allowlist,
        )
        .with_xwing_secret(Arc::new(xwing_secret))
        .with_min_seal_suite(min_seal_suite);
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        TerminatingExitPq {
            addr,
            sni,
            exit_x25519_pub: pubkey_to_bytes(&exit_pub),
            mlkem_ek,
            _endpoint: endpoint,
            accept_task,
        }
    }

    /// Drive a real [`warrenguard_multihop::PqClientSession`] through the exit's
    /// setup-stream round-trip with `request`, returning the sealed control reply
    /// the client opens (the full `/v2` handshake through the production exit
    /// termination loop: decapsulate, admit, allocate, seal reply).
    #[cfg(feature = "pq-hpke")]
    async fn client_setup_roundtrip_pq(
        exit: &TerminatingExitPq,
        request: WarrenControlMessage,
    ) -> Option<WarrenControlMessage> {
        let provider = warrenguard_tls::default_crypto_provider();
        let cfg = warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
            .expect("client config builds");
        let mut endpoint =
            Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client endpoint binds");
        endpoint.set_default_client_config(cfg);
        let conn = endpoint
            .connect(exit.addr, &exit.sni)
            .expect("connect")
            .await
            .expect("handshake");
        let exit_id = ExitId::from_bytes(ANTI_ORACLE_EXIT_ID);
        let recipient = warrenguard_multihop::XWingRecipientPublicKey::from_descriptor_bytes(
            &exit.mlkem_ek,
            &exit.exit_x25519_pub,
        )
        .expect("recipient builds");
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let session = warrenguard_multihop::PqClientSession::new(&recipient, exit_id, &mut rng)
            .expect("PQ client session");
        let plaintext = encode_control(&request).expect("encode request");
        let frame = session.seal_setup(&plaintext, 0, 0).expect("seal v2 setup");
        let bytes = warrenguard_multihop::encode_frame_v2(&frame).expect("encode v2 setup");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(&bytes).await.expect("write setup");
        let _ = send.finish();
        match tokio::time::timeout(
            Duration::from_secs(5),
            recv.read_to_end(MAX_MULTIHOP_SETUP_FRAME_BYTES),
        )
        .await
        {
            Ok(Ok(reply)) if !reply.is_empty() => warrenguard_multihop::decode_frame_v2(&reply)
                .ok()
                .and_then(|f| session.open_response(&f).ok())
                .and_then(|p| try_decode_control(&p).ok().flatten()),
            _ => None,
        }
    }

    /// Full `/v2` X-Wing handshake through the real exit termination loop: a
    /// permissive exit with an allocator must decapsulate the client's PQ setup
    /// frame, admit it, and seal an `IpAssign` the client opens.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_setup_roundtrip_admits_and_seals_the_ip_assign_reply() {
        let exit = spawn_terminating_exit_pq(None, v4_alloc());
        let request = WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let detail = client_setup_roundtrip_pq(&exit, request).await;
        match detail {
            Some(WarrenControlMessage::IpAssign { ipv4, .. }) => {
                assert_eq!(ipv4[0], 10, "assigned an exit-pool 10.x address");
            }
            other => panic!("expected a sealed IpAssign reply, got {other:?}"),
        }
    }

    /// An exit rotated to seal key generation 1, holding generation 0 as its
    /// previous one until `previous_until`, and the generation-0 material a
    /// client whose directory predates the rotation seals to.
    #[cfg(feature = "pq-hpke")]
    fn spawn_rotated_exit(previous_until: SystemTime) -> (TerminatingExitPq, TerminatingExit) {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let key_pair = |generation| {
            derive_x25519_keypair(&derive_classical_seal_ikm(&exit_key, generation))
                .expect("x25519 keypair")
        };
        let (current_x25519, current_pub) = key_pair(1);
        let (previous_x25519, previous_pub) = key_pair(0);
        let (current_xwing, current_ek) = derive_pq_seal_keys(&exit_key, 1).expect("xwing derive");
        let (previous_xwing, previous_ek) =
            derive_pq_seal_keys(&exit_key, 0).expect("xwing derive");
        assert_ne!(
            current_ek, previous_ek,
            "a generation names a new post-quantum key"
        );
        assert_ne!(
            pubkey_to_bytes(&current_pub),
            pubkey_to_bytes(&previous_pub),
            "a generation names a new classical key"
        );
        let ctx = ExitTerminateCtx::new(
            current_x25519,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_xwing_secret(Arc::new(current_xwing))
        .with_previous_seal_keys(
            PreviousSealKeys::new(previous_x25519, previous_until)
                .with_post_quantum(Arc::new(previous_xwing)),
        );
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        let sealed_to_previous_pq = TerminatingExitPq {
            addr,
            sni: sni.clone(),
            exit_x25519_pub: pubkey_to_bytes(&previous_pub),
            mlkem_ek: previous_ek,
            _endpoint: endpoint.clone(),
            accept_task: tokio::spawn(async {}),
        };
        let sealed_to_previous_classical = TerminatingExit {
            addr,
            sni,
            exit_pub: previous_pub,
            _endpoint: endpoint,
            accept_task,
        };
        (sealed_to_previous_pq, sealed_to_previous_classical)
    }

    #[cfg(feature = "pq-hpke")]
    fn plain_ip_request() -> WarrenControlMessage {
        WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        }
    }

    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exit_opens_a_session_sealed_to_the_previous_kem_key_inside_the_overlap_and_refuses_it_after()
     {
        let inside = SystemTime::now() + Duration::from_secs(3600);
        let (exit, _classical) = spawn_rotated_exit(inside);
        assert!(
            matches!(
                client_setup_roundtrip_pq(&exit, plain_ip_request()).await,
                Some(WarrenControlMessage::IpAssign { .. })
            ),
            "inside the overlap a client still holding the previous directory is served"
        );

        let after = SystemTime::now() - Duration::from_secs(1);
        let (exit, _classical) = spawn_rotated_exit(after);
        assert_eq!(
            client_setup_roundtrip_pq(&exit, plain_ip_request()).await,
            None,
            "past the overlap the previous key opens nothing"
        );
    }

    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_classical_setup_sealed_to_the_previous_key_opens_only_inside_the_overlap() {
        let (_pq, exit) = spawn_rotated_exit(SystemTime::now() + Duration::from_secs(3600));
        let (detail, _) = client_setup_roundtrip(&exit, |_| plain_ip_request()).await;
        assert!(
            matches!(detail, Some(WarrenControlMessage::IpAssign { .. })),
            "inside the overlap, got {detail:?}"
        );

        let (_pq, exit) = spawn_rotated_exit(SystemTime::now() - Duration::from_secs(1));
        let (detail, _) = client_setup_roundtrip(&exit, |_| plain_ip_request()).await;
        assert_eq!(detail, None, "past the overlap");
    }

    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rotated_exit_serves_its_current_generation() {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (rotated, _classical) = spawn_rotated_exit(SystemTime::now() - Duration::from_secs(1));
        let (current_xwing, current_ek) = derive_pq_seal_keys(&exit_key, 1).expect("xwing derive");
        let current = TerminatingExitPq {
            addr: rotated.addr,
            sni: rotated.sni.clone(),
            exit_x25519_pub: current_xwing.x25519_pubkey(),
            mlkem_ek: current_ek,
            _endpoint: rotated._endpoint.clone(),
            accept_task: tokio::spawn(async {}),
        };
        assert!(matches!(
            client_setup_roundtrip_pq(&current, plain_ip_request()).await,
            Some(WarrenControlMessage::IpAssign { .. })
        ));
    }

    /// An exit whose seed-derived keys are generation 0 of `[0x42; 32]` and
    /// whose rotating ring holds `rotation`. Returns clients that seal to the
    /// rotating set and to the seed-derived keys, post-quantum then
    /// classical.
    #[cfg(feature = "pq-hpke")]
    fn spawn_exit_with_rotation(
        rotation: SealRotation,
    ) -> (
        TerminatingExitPq,
        TerminatingExit,
        TerminatingExitPq,
        TerminatingExit,
    ) {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (seed_x25519, seed_pub) =
            derive_x25519_keypair(&derive_classical_seal_ikm(&exit_key, 0)).expect("x25519");
        let (seed_xwing, seed_ek) = derive_pq_seal_keys(&exit_key, 0).expect("xwing derive");
        let rotating = rotation.current();
        let hybrid = &rotating.public_keys()[0].public_key;
        let classical: [u8; 32] = rotating.public_keys()[1]
            .public_key
            .as_slice()
            .try_into()
            .expect("an X25519 key");
        let ctx = ExitTerminateCtx::new(
            seed_x25519,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_xwing_secret(Arc::new(seed_xwing))
        .with_seal_rotation(Arc::new(rotation));
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        let pq = |x25519: [u8; 32], ek: Vec<u8>| TerminatingExitPq {
            addr,
            sni: sni.clone(),
            exit_x25519_pub: x25519,
            mlkem_ek: ek,
            _endpoint: endpoint.clone(),
            accept_task: tokio::spawn(async {}),
        };
        let rotating_pq = pq(classical, hybrid[..hybrid.len() - classical.len()].to_vec());
        let seed_pq = pq(pubkey_to_bytes(&seed_pub), seed_ek);
        let rotating_classical = TerminatingExit {
            addr,
            sni: sni.clone(),
            exit_pub: warrenguard_multihop::test_support::pubkey_from_bytes(&classical)
                .expect("a point"),
            _endpoint: endpoint.clone(),
            accept_task: tokio::spawn(async {}),
        };
        let seed_classical = TerminatingExit {
            addr,
            sni,
            exit_pub: seed_pub,
            _endpoint: endpoint,
            accept_task,
        };
        (rotating_pq, rotating_classical, seed_pq, seed_classical)
    }

    #[cfg(feature = "pq-hpke")]
    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs()
    }

    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_exit_opens_setups_sealed_to_its_rotating_keys_and_still_to_its_seed_keys() {
        let ring = SealRotation::new(RotatingSealSet::draw(unix_now()), None);
        let (rotating_pq, rotating_classical, seed_pq, seed_classical) =
            spawn_exit_with_rotation(ring);

        for (exit, what) in [(&rotating_pq, "rotating"), (&seed_pq, "seed")] {
            assert!(
                matches!(
                    client_setup_roundtrip_pq(exit, plain_ip_request()).await,
                    Some(WarrenControlMessage::IpAssign { .. })
                ),
                "a post-quantum setup sealed to the {what} keys is served"
            );
        }
        for (exit, what) in [(&rotating_classical, "rotating"), (&seed_classical, "seed")] {
            let (detail, _) = client_setup_roundtrip(exit, |_| plain_ip_request()).await;
            assert!(
                matches!(detail, Some(WarrenControlMessage::IpAssign { .. })),
                "a classical setup sealed to the {what} key is served, got {detail:?}"
            );
        }
    }

    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rotation_only_exit_refuses_what_is_sealed_to_its_seed_keys() {
        let ring = SealRotation::new(RotatingSealSet::draw(unix_now()), None).rotation_only();
        let (rotating_pq, rotating_classical, seed_pq, seed_classical) =
            spawn_exit_with_rotation(ring);

        assert_eq!(
            client_setup_roundtrip_pq(&seed_pq, plain_ip_request()).await,
            None,
            "the node seed opens nothing once the exit opens only its rotating keys"
        );
        let (detail, _) = client_setup_roundtrip(&seed_classical, |_| plain_ip_request()).await;
        assert_eq!(detail, None, "the classical seed key opens nothing either");
        assert!(matches!(
            client_setup_roundtrip_pq(&rotating_pq, plain_ip_request()).await,
            Some(WarrenControlMessage::IpAssign { .. })
        ));
        let (detail, _) = client_setup_roundtrip(&rotating_classical, |_| plain_ip_request()).await;
        assert!(matches!(
            detail,
            Some(WarrenControlMessage::IpAssign { .. })
        ));
    }

    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rotating_set_past_its_deadline_opens_nothing() {
        let window = warrenguard_multihop::seal_rotation::SEAL_ROTATION_MAX_WINDOW_SECS
            + warrenguard_multihop::seal_rotation::SEAL_ROTATION_CLOCK_SKEW_SECS;
        let ring = SealRotation::new(RotatingSealSet::draw(unix_now() - window), None);
        let (rotating_pq, rotating_classical, _seed_pq, _seed_classical) =
            spawn_exit_with_rotation(ring);

        assert_eq!(
            client_setup_roundtrip_pq(&rotating_pq, plain_ip_request()).await,
            None,
            "an erased set must open nothing, or the rotation gives no forward secrecy"
        );
        let (detail, _) = client_setup_roundtrip(&rotating_classical, |_| plain_ip_request()).await;
        assert_eq!(detail, None);
    }

    #[test]
    fn generation_zero_is_the_identity_derivation_and_later_ones_are_pinned() {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        assert_eq!(
            derive_classical_seal_ikm(&exit_key, 0),
            derive_x25519_ikm_from_ed25519(&exit_key),
            "adopting generations changes no published key"
        );
        assert_eq!(
            hex::encode(derive_classical_seal_ikm(&exit_key, 1)),
            GENERATION_1_X25519_IKM_HEX,
            "HKDF-SHA256(salt none, ikm = seed, info = prefix || u32 BE), computed apart"
        );
        assert_ne!(
            derive_classical_seal_ikm(&exit_key, 1),
            derive_classical_seal_ikm(&exit_key, 2)
        );
    }

    fn expect_app_close(err: &quinn::ConnectionError) -> (u64, Vec<u8>) {
        match err {
            quinn::ConnectionError::ApplicationClosed(ac) => {
                (u64::from(ac.error_code), ac.reason.to_vec())
            }
            other => panic!("expected an application close, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn policy_rejections_share_one_opaque_close_and_seal_the_detail() {
        // Path A: strict allowlist, the client asserts an unlisted pubkey.
        let exit_a = spawn_terminating_exit(Some(allowlist_with(&[[0x11; 32]])), v4_alloc());
        let req_a = WarrenControlMessage::IpRequest {
            wants_daita: false,
            prefer_ipv4: None,
            client_pubkey: Some([0x22; 32]),
            wants_ipv6: false,
            pop_sig: None,
        };
        let (detail_a, close_a) = client_setup_roundtrip(&exit_a, |_| req_a.clone()).await;

        // Path B: permissive allowlist, but the IP pool is exhausted
        // (a /30 has exactly one host slot, consumed up-front).
        let alloc = Arc::new(Mutex::new(
            IpAllocator::new(Ipv4Addr::new(10, 66, 0, 0), 30, Ipv4Addr::new(10, 66, 0, 1))
                .expect("/30 pool builds"),
        ));
        assert!(
            alloc.lock().allocate(424_242).is_some(),
            "the single /30 host slot must be consumable up-front"
        );
        let exit_b = spawn_terminating_exit(None, alloc);
        let req_b = WarrenControlMessage::IpRequest {
            wants_daita: false,
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
        };
        let (detail_b, close_b) = client_setup_roundtrip(&exit_b, |_| req_b.clone()).await;

        // The CLIENT learns the cause through the HPKE-sealed reply.
        assert_eq!(
            detail_a,
            Some(WarrenControlMessage::Rejected),
            "not-allowlisted: the sealed Rejected detail must reach the client before the close"
        );
        assert_eq!(
            detail_b,
            Some(WarrenControlMessage::IpExhausted),
            "pool-exhausted: the sealed IpExhausted detail must reach the client before the close"
        );

        // The RELAY (the exit's TLS peer) must observe one identical,
        // opaque close for every policy rejection: same code, empty
        // reason bytes. Distinct codes or ASCII reasons would leak the
        // client's subscription status to a hostile relay.
        let close_a = close_a.expect("the exit must close the not-allowlisted connection promptly");
        let close_b = close_b.expect("the exit must close the pool-exhausted connection promptly");
        let (code_a, reason_a) = expect_app_close(&close_a);
        let (code_b, reason_b) = expect_app_close(&close_b);
        assert_eq!(
            code_a, code_b,
            "ANTI-ORACLE: rejection causes must share one opaque close code"
        );
        assert_eq!(
            code_a,
            u64::from(WARREN_MH_REJECTED),
            "the shared close code must be the frozen WARREN_MH_REJECTED value"
        );
        assert!(
            reason_a.is_empty() && reason_b.is_empty(),
            "ANTI-ORACLE: close reason bytes must be empty on the relay-facing branch"
        );
    }

    // ---- Proof of possession (strict allowlist mode) ----

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn strict_mode_requires_a_valid_pop_and_an_allowlisted_pubkey() {
        let account = SigningKey::from_bytes(&[0x11; 32]);
        let account_pubkey = account.verifying_key().to_bytes();
        let exit_id = ExitId::from_bytes(ANTI_ORACLE_EXIT_ID);

        let ip_request = |client_pubkey, pop_sig| WarrenControlMessage::IpRequest {
            wants_daita: false,
            prefer_ipv4: None,
            client_pubkey,
            wants_ipv6: false,
            pop_sig,
        };

        // 1) Allowlisted pubkey WITHOUT a PoP: rejected. Account pubkeys
        //    are not secret (allowlist snapshots, API headers); admitting
        //    a bare assertion hands egress to anyone who knows one.
        let exit = spawn_terminating_exit(Some(allowlist_with(&[account_pubkey])), v4_alloc());
        let refused_before =
            crate::metrics::admission_snapshot().count(SetupAdmission::WalletRefused);
        let (detail, _) =
            client_setup_roundtrip(&exit, |_| ip_request(Some(account_pubkey), None)).await;
        assert!(
            crate::metrics::admission_snapshot().count(SetupAdmission::WalletRefused)
                > refused_before,
            "a wallet setup the gate refuses is counted as refused"
        );
        assert_eq!(
            detail,
            Some(WarrenControlMessage::Rejected),
            "SECURITY: an allowlisted pubkey without a proof of possession must be rejected"
        );

        // 2) Allowlisted pubkey with a PoP signed by the WRONG key:
        //    rejected (the literal impersonation attack).
        let attacker = SigningKey::from_bytes(&[0x66; 32]);
        let exit = spawn_terminating_exit(Some(allowlist_with(&[account_pubkey])), v4_alloc());
        let (detail, _) = client_setup_roundtrip(&exit, |session| {
            let sig =
                warrenguard_multihop::sign_pop(&attacker, &exit_id, &session.encapsulated_key());
            ip_request(Some(account_pubkey), Some(sig))
        })
        .await;
        assert_eq!(
            detail,
            Some(WarrenControlMessage::Rejected),
            "SECURITY: a PoP signed by a key other than the asserted pubkey must be rejected"
        );

        // 3) Valid PoP but the pubkey is NOT allowlisted: still rejected
        //    (possession does not replace the subscription gate).
        let exit = spawn_terminating_exit(Some(allowlist_with(&[[0x99; 32]])), v4_alloc());
        let (detail, _) = client_setup_roundtrip(&exit, |session| {
            let sig =
                warrenguard_multihop::sign_pop(&account, &exit_id, &session.encapsulated_key());
            ip_request(Some(account_pubkey), Some(sig))
        })
        .await;
        assert_eq!(
            detail,
            Some(WarrenControlMessage::Rejected),
            "a valid PoP for a non-allowlisted pubkey must still be rejected"
        );

        // 4) Valid PoP + allowlisted pubkey: admitted (IpAssign).
        let exit = spawn_terminating_exit(Some(allowlist_with(&[account_pubkey])), v4_alloc());
        let (detail, _) = client_setup_roundtrip(&exit, |session| {
            let sig =
                warrenguard_multihop::sign_pop(&account, &exit_id, &session.encapsulated_key());
            ip_request(Some(account_pubkey), Some(sig))
        })
        .await;
        assert!(
            matches!(detail, Some(WarrenControlMessage::IpAssign { .. })),
            "a valid PoP for an allowlisted pubkey must be admitted, got {detail:?}"
        );
    }

    // ---- Per-session bandwidth policy ----

    #[test]
    fn session_rate_overrides_are_wallet_only_serials_get_the_default() {
        let policy = SessionRatePolicy::new();
        policy.set_policy(
            RateSpec::new(100, 1),
            [([0xAA; 32], RateOverride::Unlimited)],
        );
        // The exemption reaches the wallet key.
        assert_eq!(policy.resolve(&SessionRateKey::Wallet([0xAA; 32])), None);
        // A v7 serial with the SAME bytes still runs the network default:
        // the two key variants can never collide.
        assert_eq!(
            policy.resolve(&SessionRateKey::TokenSerial([0xAA; 32])),
            RateSpec::new(100, 1)
        );
    }

    #[test]
    fn session_rate_directions_consume_independent_budgets() {
        let policy = SessionRatePolicy::new();
        policy.set_policy(RateSpec::new(100, 1), std::iter::empty());
        let key = SessionRateKey::Wallet([0x01; 32]);
        assert!(policy.admits_uplink(&key, 100));
        assert!(!policy.admits_uplink(&key, 1), "uplink budget exhausted");
        assert!(
            policy.admits_downlink(&key, 100),
            "the downlink budget must be independent from the uplink's"
        );
        assert!(!policy.admits_downlink(&key, 1));
    }

    #[test]
    fn session_rate_sweep_drops_idle_buckets_both_directions() {
        let policy = SessionRatePolicy::new();
        policy.set_policy(RateSpec::new(100, 1), std::iter::empty());
        let key = SessionRateKey::Wallet([0x02; 32]);
        assert!(policy.admits_uplink(&key, 1));
        assert!(policy.admits_downlink(&key, 1));
        policy.sweep_idle(
            Duration::from_secs(1),
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(policy.up.tracked_count(), 0);
        assert_eq!(policy.down.tracked_count(), 0);
    }

    /// The far peer of every synthetic rate-limit packet.
    const RATE_PEER: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    /// Exit harness sharing `tun` with the test (so uplink deliveries are
    /// observable) and running `policy` when one is given.
    fn spawn_rate_limited_exit(
        policy: Option<SessionRatePolicy>,
        tun: warrenguard_transport_core::FakeTun,
        admitter: Option<Arc<dyn SessionTokenAdmitter>>,
    ) -> TerminatingExit {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (privkey, exit_pub) =
            derive_x25519_keypair(&ANTI_ORACLE_EXIT_IKM).expect("x25519 keypair derives");
        let mut ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            tun,
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_token_admitter(admitter);
        if let Some(policy) = policy {
            ctx = ctx.with_session_rate_policy(policy);
        }
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        TerminatingExit {
            addr,
            sni,
            exit_pub,
            _endpoint: endpoint,
            accept_task,
        }
    }

    /// Admitted `/v1` client that can pump DATA datagrams at the exit.
    struct DataClient {
        _endpoint: Endpoint,
        conn: quinn::Connection,
        session: ClientSession,
        assigned_ip: Ipv4Addr,
        next_seq: u64,
    }

    impl DataClient {
        /// Seal and send one `len`-byte uplink IPv4 packet sourced from this
        /// session's assigned address (so the anti-spoof gate admits it).
        fn send_uplink(&mut self, len: usize) {
            let src = self.assigned_ip;
            self.send_uplink_from(src, len);
        }

        /// Same, from an arbitrary inner source address, so a test can make
        /// the exit refuse an authenticated datagram at a NAMED gate.
        fn send_uplink_from(&mut self, src: Ipv4Addr, len: usize) {
            let mut pkt = ipv4_tcp_full(src, RATE_PEER, 51_000, 443);
            pkt.resize(len, 0);
            let seq = self.next_seq;
            self.next_seq += 1;
            let frame = self.session.seal(&pkt, 0, seq).expect("seal data frame");
            let bytes = encode_frame(&frame).expect("encode data frame");
            self.conn
                .send_datagram(bytes.into())
                .expect("send data datagram");
        }
    }

    /// Complete the setup round-trip with `build_request` and keep the
    /// admitted connection + HPKE session alive for DATA pumping.
    async fn data_client(
        exit: &TerminatingExit,
        build_request: impl FnOnce(&ClientSession) -> WarrenControlMessage,
    ) -> DataClient {
        let provider = warrenguard_tls::default_crypto_provider();
        let cfg = warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
            .expect("client config builds");
        let mut endpoint =
            Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client endpoint binds");
        endpoint.set_default_client_config(cfg);
        let conn = endpoint
            .connect(exit.addr, &exit.sni)
            .expect("connect")
            .await
            .expect("handshake");
        let exit_id = ExitId::from_bytes(ANTI_ORACLE_EXIT_ID);
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let session = ClientSession::new(&exit.exit_pub, exit_id, &mut rng).expect("HPKE setup");
        let request = build_request(&session);
        let plaintext = encode_control(&request).expect("encode request");
        let frame = session.seal(&plaintext, 0, 0).expect("seal setup frame");
        let bytes = encode_frame(&frame).expect("encode setup frame");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(&bytes).await.expect("write setup");
        let _ = send.finish();
        let reply = tokio::time::timeout(
            Duration::from_secs(5),
            recv.read_to_end(MAX_MULTIHOP_SETUP_FRAME_BYTES),
        )
        .await
        .expect("setup reply within deadline")
        .expect("setup reply readable");
        let detail = decode_frame(&reply)
            .ok()
            .and_then(|f| session.open_response(&f).ok())
            .and_then(|p| try_decode_control(&p).ok().flatten());
        let Some(WarrenControlMessage::IpAssign { ipv4, .. }) = detail else {
            panic!("expected an IpAssign, got {detail:?}");
        };
        DataClient {
            _endpoint: endpoint,
            conn,
            session,
            assigned_ip: Ipv4Addr::from(ipv4),
            next_seq: 1,
        }
    }

    /// A downlink inner packet no path's datagram budget fits.
    const OVER_ANY_DATAGRAM_BUDGET: usize = 4_000;

    /// Downlink inner sizes: the smallest TCP packet, the IPv4 minimum MTU,
    /// and a segment any QUIC path carries (its 1200-byte minimum MTU leaves
    /// more than 1024 bytes of inner budget under either frame format). The
    /// exit's own MTU discovery, which a test cannot observe, then decides
    /// nothing about what it can seal.
    const DOWNLINK_SIZES: [usize; 3] = [40, 576, 1024];

    /// Uplink inner sizes: the downlink ones, plus the largest `conn`'s own
    /// datagram budget fits under `frame_overhead` at the time of the call.
    fn uplink_sizes(conn: &quinn::Connection, frame_overhead: usize) -> [usize; 4] {
        let budget = usize::from(crate::datapath::inner_budget(
            conn.max_datagram_size(),
            frame_overhead,
        ));
        assert!(
            budget > DOWNLINK_SIZES[2],
            "every QUIC path fits a 1024-byte inner packet, the budget is {budget}"
        );
        [40, 576, 1024, budget]
    }

    /// A `len`-byte TCP packet (no SYN, so no MSS clamp applies) with a
    /// consistent IPv4 total length.
    fn sized_tcp(src: Ipv4Addr, dst: Ipv4Addr, len: usize) -> Vec<u8> {
        let (src_port, dst_port) = if src == RATE_PEER {
            (443, 51_000)
        } else {
            (51_000, 443)
        };
        let mut pkt = ipv4_tcp_full(src, dst, src_port, dst_port);
        pkt.resize(len, 0);
        pkt[2..4].copy_from_slice(&u16::try_from(len).expect("an IPv4 length").to_be_bytes());
        pkt
    }

    /// Sends one inner packet of each of `up_sizes` up and of
    /// [`DOWNLINK_SIZES`] down a live session and checks what came out: every
    /// uplink size on the TUN, every downlink size opened by the client, and a
    /// downlink packet over the datagram budget reflected into the TUN as ICMP
    /// frag-needed instead of sent. `open_down` opens one downlink datagram
    /// into its inner plaintext.
    async fn exchange_every_size(
        tun: &warrenguard_transport_core::FakeTun,
        conn: &quinn::Connection,
        assigned: Ipv4Addr,
        up_sizes: &[usize],
        mut send_up: impl FnMut(&[u8]),
        open_down: impl Fn(&[u8]) -> Option<Vec<u8>>,
        context: &str,
    ) {
        // Inner packets only: a control frame the exit sends on its own is
        // not part of what this exchange measures.
        let next_inner = || async {
            loop {
                let datagram =
                    tokio::time::timeout(Duration::from_secs(5), conn.read_datagram()).await;
                let Ok(datagram) = datagram else {
                    return None;
                };
                let plaintext = open_down(&datagram.expect("read downlink datagram"))
                    .unwrap_or_else(|| panic!("{context}: a downlink datagram does not open"));
                if plaintext.first() != Some(&warrenguard_multihop::CONTROL_FIRST_BYTE) {
                    return Some(plaintext);
                }
            }
        };

        for &len in up_sizes {
            send_up(&sized_tcp(assigned, RATE_PEER, len));
        }
        let mut delivered: Vec<usize> =
            settled_tun_outbound(tun, up_sizes.len(), Duration::from_secs(5))
                .await
                .iter()
                .map(Vec::len)
                .collect();
        delivered.sort_unstable();
        assert_eq!(
            delivered, up_sizes,
            "{context}: every uplink size must reach the TUN"
        );

        for len in DOWNLINK_SIZES {
            tun.inject_inbound(sized_tcp(RATE_PEER, assigned, len));
        }
        tun.inject_inbound(sized_tcp(RATE_PEER, assigned, OVER_ANY_DATAGRAM_BUDGET));
        let mut opened = Vec::new();
        while opened.len() < DOWNLINK_SIZES.len() {
            let plaintext = next_inner()
                .await
                .unwrap_or_else(|| panic!("{context}: the downlink stalled after {opened:?}"));
            opened.push(plaintext.len());
        }
        opened.sort_unstable();
        assert_eq!(
            opened, DOWNLINK_SIZES,
            "{context}: every downlink size must reach the client"
        );

        let reflected = settled_tun_outbound(tun, 1, Duration::from_secs(5)).await;
        assert!(
            reflected.len() == 1
                && reflected[0].get(9) == Some(&1)
                && reflected[0].get(20..22) == Some(&[3, 4][..]),
            "{context}: the packet over the datagram budget must come back as one ICMP \
             frag-needed, got packets of {:?} bytes",
            reflected.iter().map(Vec::len).collect::<Vec<_>>()
        );
        let stray = tokio::time::timeout(Duration::from_millis(300), next_inner()).await;
        assert!(
            stray.is_err(),
            "{context}: the packet over the datagram budget must not reach the client, \
             a {:?}-byte packet did",
            stray.ok().flatten().map(|p| p.len())
        );
    }

    /// Accumulate TUN deliveries until `at_least` arrived or `deadline`
    /// elapsed, then keep draining for one settle beat so a packet that
    /// SHOULD have been dropped had time to show up before the caller
    /// asserts the exact count.
    async fn settled_tun_outbound(
        tun: &warrenguard_transport_core::FakeTun,
        at_least: usize,
        deadline: Duration,
    ) -> Vec<Vec<u8>> {
        let mut got: Vec<Vec<u8>> = Vec::new();
        let start = Instant::now();
        while got.len() < at_least && start.elapsed() < deadline {
            got.extend(tun.take_outbound());
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        got.extend(tun.take_outbound());
        got
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_node_counters_see_the_real_pump_forward_and_refuse_uplink() {
        // The plumbing test, not the arithmetic one: an incident-driven
        // observability feature once shipped dead because it sampled a map
        // the serving path never wrote (2026-07-17). So this drives the
        // REAL accept loop, a real QUIC connection and the real rx pump,
        // and reads the node-wide block a deployer's /metrics scrapes.
        //
        // Deltas, and `>=`: the block is process-wide by design, so every
        // other test in this binary folds into it too. Only this session's
        // own contribution is asserted.
        let _replays = REPLAY_COUNTER.lock().await;
        let before = crate::metrics::uplink_snapshot();
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let mut client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x5E; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;

        // Three datagrams the exit must forward, then four it must refuse
        // at the anti-spoof gate: authenticated uplink claiming a source
        // address this session was never assigned.
        for _ in 0..3 {
            client.send_uplink(100);
        }
        let forwarded = settled_tun_outbound(&tun, 3, Duration::from_secs(5)).await;
        assert_eq!(forwarded.len(), 3, "the healthy uplink must reach the TUN");
        for _ in 0..4 {
            client.send_uplink_from(Ipv4Addr::new(10, 66, 0, 254), 100);
        }
        let after_spoof = settled_tun_outbound(&tun, 0, Duration::from_secs(1)).await;
        assert!(
            after_spoof.is_empty(),
            "a spoofed inner source must never reach the TUN"
        );

        // End the session so the pump publishes its tail, then let the
        // close propagate.
        client.conn.close(0u32.into(), b"done");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let after = crate::metrics::uplink_snapshot();

        assert!(
            after.received - before.received >= 7,
            "the node must count every datagram it read: {} to {}",
            before.received,
            after.received
        );
        assert!(
            after.authenticated - before.authenticated >= 7,
            "all seven cleared decode, session and AEAD: {} to {}",
            before.authenticated,
            after.authenticated
        );
        assert!(
            after.forwarded - before.forwarded >= 3,
            "the three admitted packets reached the TUN: {} to {}",
            before.forwarded,
            after.forwarded
        );
        assert!(
            after.dropped_spoofed_source - before.dropped_spoofed_source >= 4,
            "the four spoofed packets are named by their own gate: {} to {}",
            before.dropped_spoofed_source,
            after.dropped_spoofed_source
        );
        assert_eq!(
            after.dropped_decode, before.dropped_decode,
            "nothing this session sent failed to decode"
        );
        assert_eq!(
            after.dropped_replay, before.dropped_replay,
            "nothing this session sent was a replay"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn uplink_over_budget_is_dropped_and_a_live_policy_update_uncaps() {
        // 250 B of burst at a negligible refill: of five 100 B packets only
        // the first two fit the budget.
        let policy = SessionRatePolicy::new();
        policy.set_policy(RateSpec::new(250, 1), std::iter::empty());
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(Some(policy.clone()), tun.clone(), None);
        let mut client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x3C; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        for _ in 0..5 {
            client.send_uplink(100);
        }
        let got = settled_tun_outbound(&tun, 2, Duration::from_secs(5)).await;
        assert_eq!(
            got.len(),
            2,
            "a 250 B budget must admit exactly two 100 B packets"
        );

        // Live update on the SAME handle: the capped session must uncap on
        // its next packets without reconnecting.
        policy.set_policy(None, std::iter::empty());
        for _ in 0..3 {
            client.send_uplink(100);
        }
        let got = settled_tun_outbound(&tun, 3, Duration::from_secs(5)).await;
        assert_eq!(
            got.len(),
            3,
            "after the live uncap every packet must reach the TUN"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn downlink_over_budget_is_dropped_before_sealing() {
        let policy = SessionRatePolicy::new();
        policy.set_policy(RateSpec::new(250, 1), std::iter::empty());
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(Some(policy), tun.clone(), None);
        let client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x3D; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        for _ in 0..5 {
            let mut pkt = ipv4_tcp_full(RATE_PEER, client.assigned_ip, 443, 51_000);
            pkt.resize(100, 0);
            tun.inject_inbound(pkt);
        }
        let mut received = 0usize;
        while let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(700), client.conn.read_datagram()).await
        {
            received += 1;
        }
        assert_eq!(
            received, 2,
            "a 250 B downlink budget must seal exactly two 100 B packets"
        );
    }

    /// A TCP segment the connection's budget no longer fits reaches the
    /// client cut into segments that do, carrying the same bytes in order: a
    /// sender that never acts on the fragmentation-needed (an IPv6 one under
    /// 1280, an anycast front end) is not left retransmitting into a drop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_downlink_tcp_segment_over_the_budget_reaches_the_client_cut_to_fit() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x3F; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        let mut segment = ipv4_tcp_full(RATE_PEER, client.assigned_ip, 443, 51_000);
        segment.resize(40 + 3_000, 0);
        segment[2..4].copy_from_slice(&3_040u16.to_be_bytes());
        segment[32] = 0x50; // a 20-byte TCP header
        segment[33] = 0x10; // ACK
        for (i, b) in segment[40..].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        tun.inject_inbound(segment.clone());
        let mut pieces = Vec::new();
        while let Ok(Ok(datagram)) =
            tokio::time::timeout(Duration::from_millis(700), client.conn.read_datagram()).await
        {
            let frame = decode_frame(&datagram).expect("a downlink frame");
            pieces.push(
                client
                    .session
                    .open_response(&frame)
                    .expect("a downlink frame of this session"),
            );
        }
        assert!(
            pieces.len() >= 3,
            "3000 bytes of payload cannot fit fewer than three datagrams, got {}",
            pieces.len()
        );
        let carried: Vec<u8> = pieces.iter().flat_map(|p| p[40..].to_vec()).collect();
        assert_eq!(
            carried,
            segment[40..],
            "the pieces carry the segment's payload whole and in order"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_exempt_wallet_runs_uncapped_through_the_pump() {
        let wallet = [0x3E; 32];
        let policy = SessionRatePolicy::new();
        policy.set_policy(RateSpec::new(250, 1), [(wallet, RateOverride::Unlimited)]);
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(Some(policy), tun.clone(), None);
        let mut client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some(wallet),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        for _ in 0..5 {
            client.send_uplink(100);
        }
        let got = settled_tun_outbound(&tun, 5, Duration::from_secs(5)).await;
        assert_eq!(
            got.len(),
            5,
            "an exempt wallet must deliver every packet despite the capped default"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_v7_serial_session_runs_the_network_default_cap() {
        // The exemption below targets a WALLET whose bytes equal the v7
        // token serial; a serial key must never match it, so the anonymous
        // session runs the capped default.
        let admitter = Arc::new(FakeMhAdmitter {
            deny: false,
            rate: None,
        }) as Arc<dyn SessionTokenAdmitter>;
        let policy = SessionRatePolicy::new();
        policy.set_policy(
            RateSpec::new(250, 1),
            [([0xAB; 32], RateOverride::Unlimited)],
        );
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(Some(policy), tun.clone(), Some(admitter));
        let mut client = data_client(&exit, |s| {
            s.build_ip_request_v7(vec![a_session_token(0xAB)], None, false, false)
        })
        .await;
        for _ in 0..5 {
            client.send_uplink(100);
        }
        let got = settled_tun_outbound(&tun, 2, Duration::from_secs(5)).await;
        assert_eq!(
            got.len(),
            2,
            "a v7 serial must run the default cap, never a wallet exemption"
        );
    }

    /// Delivered uplink packets for a v7 session whose admitter reports
    /// `rate`, under a 250 B default that alone passes two of five.
    async fn uplink_delivered_under_token_rate(rate: RateOverride) -> usize {
        let admitter = Arc::new(FakeMhAdmitter {
            deny: false,
            rate: Some(rate),
        }) as Arc<dyn SessionTokenAdmitter>;
        let policy = SessionRatePolicy::new();
        policy.set_policy(RateSpec::new(250, 1), std::iter::empty());
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(Some(policy), tun.clone(), Some(admitter));
        let mut client = data_client(&exit, |s| {
            s.build_ip_request_v7(vec![a_session_token(0xAC)], None, false, false)
        })
        .await;
        for _ in 0..5 {
            client.send_uplink(100);
        }
        settled_tun_outbound(&tun, 5, Duration::from_secs(5))
            .await
            .len()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_v7_session_whose_token_is_exempt_runs_uncapped() {
        assert_eq!(
            uplink_delivered_under_token_rate(RateOverride::Unlimited).await,
            5,
            "the rate class the token carries must override the capped default"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_v7_session_whose_token_names_a_cap_runs_that_cap() {
        let cap = RateSpec::new(150, 1).expect("non-zero rate");
        assert_eq!(
            uplink_delivered_under_token_rate(RateOverride::Limit(cap)).await,
            1,
            "a 150 B class budget passes one 100 B packet where the default passes two"
        );
    }

    /// A `/v2` client admitted through a real setup exchange, sending DATA
    /// datagrams over its own QUIC connection to a real accept loop.
    #[cfg(feature = "pq-hpke")]
    struct PqDataClient {
        harness: ExitHarness,
        _endpoint: Endpoint,
        conn: Connection,
        session: warrenguard_multihop::PqClientSession,
        /// The exit's descriptor key, for a test that rekeys the session.
        recipient: warrenguard_multihop::XWingRecipientPublicKey,
        assigned: Ipv4Addr,
    }

    #[cfg(feature = "pq-hpke")]
    impl PqDataClient {
        /// A 100-byte uplink packet from the assigned address.
        fn packet(&self, src_port: u16) -> Vec<u8> {
            let mut pkt = ipv4_tcp_full(self.assigned, RATE_PEER, src_port, 443);
            pkt.resize(100, 0);
            pkt
        }

        fn send(&self, frame: &warrenguard_multihop::WarrenMultihopFrameV2) {
            let bytes = encode_frame_v2(frame).expect("encode v2 data frame");
            self.conn
                .send_datagram(bytes.into())
                .expect("send v2 datagram");
        }

        fn send_data(&self, seq: u64, pkt: &[u8]) {
            let frame = self.session.seal(pkt, 0, seq).expect("seal v2 data frame");
            self.send(&frame);
        }
    }

    #[cfg(feature = "pq-hpke")]
    async fn pq_data_client(
        tun: warrenguard_transport_core::FakeTun,
        configure: impl FnOnce(
            ExitTerminateCtx<warrenguard_transport_core::FakeTun>,
        ) -> ExitTerminateCtx<warrenguard_transport_core::FakeTun>,
    ) -> PqDataClient {
        pq_data_client_with(tun, configure, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x4A; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await
    }

    /// [`pq_data_client`] with the setup request `build_request` makes from
    /// the client's session.
    #[cfg(feature = "pq-hpke")]
    async fn pq_data_client_with(
        tun: warrenguard_transport_core::FakeTun,
        configure: impl FnOnce(
            ExitTerminateCtx<warrenguard_transport_core::FakeTun>,
        ) -> ExitTerminateCtx<warrenguard_transport_core::FakeTun>,
        build_request: impl FnOnce(&warrenguard_multihop::PqClientSession) -> WarrenControlMessage,
    ) -> PqDataClient {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let x25519_ikm = derive_x25519_ikm_from_ed25519(&exit_key);
        let (privkey, exit_pub) = derive_x25519_keypair(&x25519_ikm).expect("x25519 keypair");
        let (xwing_secret, mlkem_ek) =
            derive_exit_xwing_from_identity(&exit_key).expect("xwing derive");
        let ctx = configure(
            ExitTerminateCtx::new(
                privkey,
                ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
                tun,
                None,
                None,
                v4_alloc(),
                None,
                None,
            )
            .with_xwing_secret(Arc::new(xwing_secret)),
        );
        let harness = spawn_exit_accept_loop(&exit_key, ctx);

        let provider = warrenguard_tls::default_crypto_provider();
        let cfg = warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
            .expect("client config builds");
        let mut endpoint =
            Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client endpoint binds");
        endpoint.set_default_client_config(cfg);
        let conn = endpoint
            .connect(harness.addr, &harness.sni)
            .expect("connect")
            .await
            .expect("handshake");
        let exit_id = ExitId::from_bytes(ANTI_ORACLE_EXIT_ID);
        let recipient = warrenguard_multihop::XWingRecipientPublicKey::from_descriptor_bytes(
            &mlkem_ek,
            &pubkey_to_bytes(&exit_pub),
        )
        .expect("recipient builds");
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let session = warrenguard_multihop::PqClientSession::new(&recipient, exit_id, &mut rng)
            .expect("PQ client session");
        let request = build_request(&session);
        let plaintext = encode_control(&request).expect("encode request");
        let frame = session.seal_setup(&plaintext, 0, 0).expect("seal v2 setup");
        let bytes = encode_frame_v2(&frame).expect("encode v2 setup");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(&bytes).await.expect("write setup");
        let _ = send.finish();
        let reply = tokio::time::timeout(
            Duration::from_secs(5),
            recv.read_to_end(MAX_MULTIHOP_SETUP_FRAME_BYTES),
        )
        .await
        .expect("setup reply within deadline")
        .expect("setup reply readable");
        let detail = decode_frame_v2(&reply)
            .ok()
            .and_then(|f| session.open_response(&f).ok())
            .and_then(|p| try_decode_control(&p).ok().flatten());
        let Some(WarrenControlMessage::IpAssign { ipv4, .. }) = detail else {
            panic!("expected a PQ IpAssign, got {detail:?}");
        };
        PqDataClient {
            harness,
            _endpoint: endpoint,
            conn,
            session,
            recipient,
            assigned: Ipv4Addr::from(ipv4),
        }
    }

    /// The `/v2` pump runs the same uplink gate as the classical one: a
    /// capped PQ session must drop its over-budget DATA packets before the
    /// TUN.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_uplink_over_budget_is_dropped() {
        let policy = SessionRatePolicy::new();
        policy.set_policy(RateSpec::new(250, 1), std::iter::empty());
        let tun = warrenguard_transport_core::FakeTun::new();
        let client = pq_data_client(tun.clone(), |ctx| ctx.with_session_rate_policy(policy)).await;

        for seq in 1..=5u64 {
            client.send_data(seq, &client.packet(51_000));
        }
        let got = settled_tun_outbound(&tun, 2, Duration::from_secs(5)).await;
        client.harness.accept_task.abort();
        assert_eq!(
            got.len(),
            2,
            "a 250 B budget must admit exactly two 100 B PQ packets"
        );
    }

    /// Only an authenticated datagram may choose the session the
    /// connection's keepalive refreshes. A forged one (a fresh
    /// `encapsulated_key` with a junk ML-KEM ciphertext, which builds a
    /// throwaway session and then fails the AEAD) must leave the keepalive
    /// on the client's real session; otherwise an idle gap longer than the
    /// cache TTL evicts that session and black-holes the client's next
    /// packet.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_forged_frame_does_not_steer_the_session_keepalive() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let client = pq_data_client(tun.clone(), |ctx| ctx).await;
        client.send_data(1, &client.packet(51_001));
        let got = settled_tun_outbound(&tun, 1, Duration::from_secs(5)).await;
        assert_eq!(got.len(), 1, "the authenticated packet is delivered");

        let mut forged = client
            .session
            .seal(&client.packet(51_002), 0, 2)
            .expect("seal");
        forged.encapsulated_key = [0x77; 32];
        forged.pq_ct = vec![0x55; client.session.pq_ct().len()];
        client.send(&forged);

        tokio::time::sleep(SESSION_CACHE_TTL + Duration::from_secs(1)).await;
        // The real session must survive the idle gap on the keepalive alone,
        // for packets of every size both ways.
        let sizes = uplink_sizes(&client.conn, MULTIHOP_FRAME_V2_DATA_MAX_OVERHEAD);
        let mut seq = 3;
        exchange_every_size(
            &tun,
            &client.conn,
            client.assigned,
            &sizes,
            |pkt| {
                client.send_data(seq, pkt);
                seq += 1;
            },
            |datagram| {
                decode_frame_v2(datagram)
                    .ok()
                    .and_then(|frame| client.session.open_response(&frame).ok())
            },
            "after the idle gap",
        )
        .await;
        client.harness.accept_task.abort();
    }

    /// A `/v2` connection that sends nothing after its setup keeps its
    /// session. A bonded client attaches legs it has no traffic for yet, so a
    /// leg's first DATA frame can come many seconds after its setup, and the
    /// frame carries no `pq_ct` the exit could rebuild an evicted session
    /// from: every frame of that leg would be dropped until the client's next
    /// rekey.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_a_connection_idle_from_its_setup_keeps_its_session() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let client = pq_data_client(tun.clone(), |ctx| ctx).await;

        tokio::time::sleep(SESSION_CACHE_TTL + Duration::from_secs(1)).await;
        client.send_data(1, &client.packet(51_003));
        let got = settled_tun_outbound(&tun, 1, Duration::from_secs(5)).await;
        client.harness.accept_task.abort();
        assert_eq!(
            got.len(),
            1,
            "the first packet of a connection idle since its setup must reach the TUN"
        );
    }

    /// Frames that name the session their own live connection was set up
    /// with, after that session left the cache, are counted apart from every
    /// other session miss: only an eviction under a connection that is still
    /// up produces them, and the client loses every frame of that connection
    /// until it sends key material again. A frame under a key the exit never
    /// established stays an ordinary session miss.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_frames_into_a_live_connection_s_evicted_session_are_counted_apart() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let mut cache = None;
        let client = pq_data_client(tun.clone(), |ctx| {
            cache = Some(ctx.pq_cache.clone());
            ctx
        })
        .await;
        let cache = cache.expect("the exit context carries its PQ session cache");
        let before = crate::metrics::uplink_snapshot();

        let mut foreign = client
            .session
            .seal(&client.packet(51_004), 0, 1)
            .expect("seal");
        foreign.encapsulated_key = [0x66; 32];
        client.send(&foreign);
        cache.inner.lock().map.clear();
        client.send_data(2, &client.packet(51_005));
        client.send_data(3, &client.packet(51_006));
        let delivered = settled_tun_outbound(&tun, 0, Duration::from_secs(1)).await;

        // The pump publishes its tail when it ends.
        client.conn.close(0u32.into(), b"done");
        tokio::time::sleep(Duration::from_millis(500)).await;
        client.harness.accept_task.abort();
        let after = crate::metrics::uplink_snapshot();

        assert!(delivered.is_empty(), "no frame had a session to open it");
        assert!(
            after.dropped_session - before.dropped_session >= 3,
            "all three frames are session misses: {} to {}",
            before.dropped_session,
            after.dropped_session
        );
        // Exact, unlike the other node-wide deltas: no other test in this
        // binary evicts a live connection's session, and the foreign-key
        // miss must not show up here.
        assert_eq!(
            after.dropped_session_evicted - before.dropped_session_evicted,
            2,
            "only the two frames under the connection's own session count as an eviction"
        );
    }

    /// Publish a drain on `drain_tx` and require what a client attached to the
    /// exit must observe: the sealed `ExitDraining` advisory on the datagram
    /// path (`open` opens one downlink datagram with the client's session),
    /// then the connection closed with the drain code at the deadline.
    async fn drain_then_expect_advisory_and_close(
        drain_tx: &watch::Sender<Option<DrainAdvisory>>,
        conn: &quinn::Connection,
        open: impl Fn(&[u8]) -> Option<Vec<u8>>,
    ) {
        let deadline_unix_secs = unix_now_secs() + 2;
        drain_tx.send_replace(Some(DrainAdvisory {
            deadline_unix_secs,
            reason_code: 3,
        }));

        let advisory = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let datagram = conn
                    .read_datagram()
                    .await
                    .expect("the session stays open until the drain deadline");
                let control = open(&datagram)
                    .and_then(|plaintext| try_decode_control(&plaintext).ok().flatten());
                if let Some(msg) = control {
                    return msg;
                }
            }
        })
        .await
        .expect("the session must receive the drain advisory before the deadline");
        assert_eq!(
            advisory,
            WarrenControlMessage::ExitDraining {
                deadline_unix_secs,
                reason_code: 3,
            },
            "the advisory must carry the exit's deadline and reason verbatim"
        );

        let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("the exit must close the session at the drain deadline");
        let (code, _) = expect_app_close(&closed);
        assert_eq!(
            code,
            u64::from(WARREN_MH_DRAINING),
            "a session still attached at the deadline is closed with the drain code"
        );
    }

    /// With the `/v2` drain signal on, a drained exit tells a `/v2` session
    /// to leave before it closes it. Without the advisory and the deadline
    /// close, a post-quantum client, the default one, learns of the
    /// maintenance only when the exit process is killed under it.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_draining_exit_advises_a_pq_session_then_closes_it_at_the_deadline() {
        let (drain_tx, drain_rx) = watch::channel::<Option<DrainAdvisory>>(None);
        let tun = warrenguard_transport_core::FakeTun::new();
        let client = pq_data_client(tun, |ctx| {
            ctx.with_drain_rx(drain_rx).with_v2_drain_signal()
        })
        .await;
        drain_then_expect_advisory_and_close(&drain_tx, &client.conn, |datagram| {
            decode_frame_v2(datagram)
                .ok()
                .and_then(|frame| client.session.open_response(&frame).ok())
        })
        .await;
        client.harness.accept_task.abort();
    }

    /// Unless the deployer switches the `/v2` drain signal on, a draining
    /// exit leaves a `/v2` session alone: no advisory, no close at the
    /// deadline, traffic keeps flowing until the process stops. Installed
    /// clients tear a working tunnel down on the advisory and redial the
    /// drained exit even when it is the only one they may use, so the
    /// signal stays off until those clients are gone.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_draining_exit_leaves_a_pq_session_alone_without_the_v2_drain_signal() {
        let (drain_tx, drain_rx) = watch::channel::<Option<DrainAdvisory>>(None);
        let tun = warrenguard_transport_core::FakeTun::new();
        let client = pq_data_client(tun.clone(), |ctx| ctx.with_drain_rx(drain_rx)).await;
        let deadline_unix_secs = unix_now_secs() + 2;
        drain_tx.send_replace(Some(DrainAdvisory {
            deadline_unix_secs,
            reason_code: 3,
        }));

        // Longer than the deadline, and than one re-emit interval: an
        // advisory and a deadline close would both have landed by then.
        let observed = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let datagram = client.conn.read_datagram().await?;
                let control = decode_frame_v2(&datagram)
                    .ok()
                    .and_then(|frame| client.session.open_response(&frame).ok())
                    .and_then(|plaintext| try_decode_control(&plaintext).ok().flatten());
                if let Some(advisory @ WarrenControlMessage::ExitDraining { .. }) = control {
                    return Ok::<_, quinn::ConnectionError>(advisory);
                }
            }
        })
        .await;
        assert!(
            observed.is_err(),
            "a /v2 session got the drain signal while it is off: {observed:?}"
        );
        assert!(
            client.conn.close_reason().is_none(),
            "the session outlives the drain deadline"
        );
        client.send_data(1, &client.packet(51_002));
        let got = settled_tun_outbound(&tun, 1, Duration::from_secs(5)).await;
        client.harness.accept_task.abort();
        assert_eq!(
            got.len(),
            1,
            "the session still forwards after the drain deadline"
        );
    }

    /// The classical twin: the same advisory and deadline close for a `/v1`
    /// session, sealed and framed the classical way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_draining_exit_advises_a_v1_session_then_closes_it_at_the_deadline() {
        let (drain_tx, drain_rx) = watch::channel::<Option<DrainAdvisory>>(None);
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (privkey, exit_pub) =
            derive_x25519_keypair(&ANTI_ORACLE_EXIT_IKM).expect("x25519 keypair derives");
        let ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        )
        .with_drain_rx(drain_rx);
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        let exit = TerminatingExit {
            addr,
            sni,
            exit_pub,
            _endpoint: endpoint,
            accept_task,
        };
        let client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x3E; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        drain_then_expect_advisory_and_close(&drain_tx, &client.conn, |datagram| {
            decode_frame(datagram)
                .ok()
                .and_then(|frame| client.session.open_response(&frame).ok())
        })
        .await;
    }

    /// The `/v1` session cache reclaims expired sessions at most once per TTL
    /// instead of on every datagram. A client idle past the TTL comes back to
    /// a session the exit rebuilds from its next frame, and packets of every
    /// size must keep flowing both ways across that gap, with the one over the
    /// datagram budget still reflected as frag-needed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn v1_packets_of_every_size_flow_both_ways_across_a_session_cache_sweep() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x41; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        let sizes = uplink_sizes(&client.conn, MULTIHOP_FRAME_MAX_OVERHEAD);
        let mut seq = client.next_seq;

        for (idle_first, context) in [(false, "before the idle gap"), (true, "after the idle gap")]
        {
            if idle_first {
                tokio::time::sleep(SESSION_CACHE_TTL + Duration::from_secs(1)).await;
            }
            exchange_every_size(
                &tun,
                &client.conn,
                client.assigned_ip,
                &sizes,
                |pkt| {
                    let frame = client.session.seal(pkt, 0, seq).expect("seal data frame");
                    let bytes = encode_frame(&frame).expect("encode data frame");
                    client
                        .conn
                        .send_datagram(bytes.into())
                        .expect("send data datagram");
                    seq += 1;
                },
                |datagram| {
                    decode_frame(datagram)
                        .ok()
                        .and_then(|frame| client.session.open_response(&frame).ok())
                },
                context,
            )
            .await;
        }
        exit.accept_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_exit_without_a_rate_policy_delivers_everything() {
        // The no-policy default must stay today's behaviour: no cap, no
        // drop, whatever the traffic shape.
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let mut client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x3F; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        for _ in 0..5 {
            client.send_uplink(100);
        }
        let got = settled_tun_outbound(&tun, 5, Duration::from_secs(5)).await;
        assert_eq!(got.len(), 5, "without a policy nothing may be dropped");
    }

    // ---- session binding and setup freshness (doc 116) ----

    fn dated_wallet(client_unix_secs: u64) -> WarrenControlMessage {
        WarrenControlMessage::IpRequestDated {
            prefer_ipv4: None,
            client_pubkey: Some([0x5D; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
            client_unix_secs,
        }
    }

    fn setup_refused(code: warrenguard_multihop::SetupRefusalCode) -> WarrenControlMessage {
        WarrenControlMessage::SetupRefused {
            reason_code: code.code(),
        }
    }

    /// Next datagram the exit sends this client, raw.
    async fn next_downlink(conn: &quinn::Connection) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
            .await
            .expect("a downlink datagram within the deadline")
            .expect("readable downlink")
            .to_vec()
    }

    /// Send these exact setup bytes on a fresh connection and open the reply
    /// with `session`. The connection is handed back, so a caller can either
    /// keep an admitted one alive or read the close of a refused one.
    async fn setup_bytes_roundtrip(
        exit: &TerminatingExit,
        session: &ClientSession,
        bytes: &[u8],
    ) -> (Option<WarrenControlMessage>, Endpoint, quinn::Connection) {
        let provider = warrenguard_tls::default_crypto_provider();
        let cfg = warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
            .expect("client config builds");
        let mut endpoint =
            Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client endpoint binds");
        endpoint.set_default_client_config(cfg);
        let conn = endpoint
            .connect(exit.addr, &exit.sni)
            .expect("connect")
            .await
            .expect("handshake");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(bytes).await.expect("write setup");
        let _ = send.finish();
        let detail = match tokio::time::timeout(
            Duration::from_secs(5),
            recv.read_to_end(MAX_MULTIHOP_SETUP_FRAME_BYTES),
        )
        .await
        {
            Ok(Ok(reply)) if !reply.is_empty() => decode_frame(&reply)
                .ok()
                .and_then(|f| session.open_response(&f).ok())
                .and_then(|p| try_decode_control(&p).ok().flatten()),
            _ => None,
        };
        (detail, endpoint, conn)
    }

    fn spawn_exit_with_binding(policy: SessionBindingPolicy) -> TerminatingExit {
        spawn_exit_with_ctx(|ctx| ctx.with_session_binding_policy(policy))
    }

    fn spawn_exit_with_ctx(
        configure: impl FnOnce(
            ExitTerminateCtx<warrenguard_transport_core::FakeTun>,
        ) -> ExitTerminateCtx<warrenguard_transport_core::FakeTun>,
    ) -> TerminatingExit {
        let exit_key = SigningKey::from_bytes(&[0x42; 32]);
        let (privkey, exit_pub) =
            derive_x25519_keypair(&ANTI_ORACLE_EXIT_IKM).expect("x25519 keypair derives");
        let ctx = ExitTerminateCtx::new(
            privkey,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            warrenguard_transport_core::FakeTun::new(),
            None,
            None,
            v4_alloc(),
            None,
            None,
        );
        let ctx = configure(ctx);
        let ExitHarness {
            addr,
            sni,
            endpoint,
            accept_task,
        } = spawn_exit_accept_loop(&exit_key, ctx);
        TerminatingExit {
            addr,
            sni,
            exit_pub,
            _endpoint: endpoint,
            accept_task,
        }
    }

    /// The attack this binding exists for: the entry relay forwards the
    /// client's setup untouched, then injects frames sealed under a session
    /// of its own (anyone holding the exit's published key can make one) on
    /// the same connection. On a bound connection they never reach the cache,
    /// so the relay neither sends as the client nor reads its downlink.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_relay_session_on_a_bound_connection_never_takes_the_downlink() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let mut client = data_client(&exit, |_| dated_wallet(warrenguard_config::unix_now())).await;
        client.send_uplink(100);
        assert_eq!(
            settled_tun_outbound(&tun, 1, Duration::from_secs(5))
                .await
                .len(),
            1,
            "the client's own uplink flows"
        );

        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let relay = ClientSession::new(
            &exit.exit_pub,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            &mut rng,
        )
        .expect("the relay's own session");
        let dummy = vec![DAITA_DUMMY_FIRST_BYTE; 64];
        let as_client = sized_tcp(client.assigned_ip, RATE_PEER, 120);
        for (seq, plaintext) in [(0u64, &dummy), (1, &as_client)] {
            let frame = relay.seal(plaintext, 0, seq).expect("relay seal");
            client
                .conn
                .send_datagram(encode_frame(&frame).expect("encode").into())
                .expect("inject on the client's connection");
        }
        assert!(
            settled_tun_outbound(&tun, 0, Duration::from_secs(1))
                .await
                .is_empty(),
            "SECURITY: the relay's uplink must never leave the exit as the client"
        );

        for len in [40, 576, 1024] {
            tun.inject_inbound(sized_tcp(RATE_PEER, client.assigned_ip, len));
            let frame = decode_frame(&next_downlink(&client.conn).await).expect("a v1 frame");
            assert!(
                relay.open_response(&frame).is_err(),
                "SECURITY: the client's downlink must not open under the relay's session"
            );
            assert_eq!(
                client
                    .session
                    .open_response(&frame)
                    .expect("still sealed to the client")
                    .len(),
                len
            );
        }
    }

    /// A bound connection moves to a new epoch only when the client announced
    /// its key, sealed under the epoch it already holds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bound_connection_takes_a_new_epoch_only_once_the_client_announced_it() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let mut client = data_client(&exit, |_| dated_wallet(warrenguard_config::unix_now())).await;
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        client
            .session
            .rekey(&exit.exit_pub, &mut rng)
            .expect("client rekey");
        let send_new_epoch = |client: &mut DataClient, len: usize| {
            let seq = client.next_seq;
            client.next_seq += 1;
            let frame = client
                .session
                .seal(&sized_tcp(client.assigned_ip, RATE_PEER, len), 1, seq)
                .expect("seal under epoch 1");
            client
                .conn
                .send_datagram(encode_frame(&frame).expect("encode").into())
                .expect("send");
        };

        send_new_epoch(&mut client, 100);
        assert!(
            settled_tun_outbound(&tun, 0, Duration::from_secs(1))
                .await
                .is_empty(),
            "an epoch the client never announced is dropped"
        );

        let announce = encode_control(&WarrenControlMessage::SessionRekey {
            new_encapsulated_key: client.session.encapsulated_key(),
            new_epoch: 1,
        })
        .expect("encode announcement");
        let seq = client.next_seq;
        client.next_seq += 1;
        let frame = client
            .session
            .seal_pending_old_epoch(&announce, seq)
            .expect("seal under epoch 0");
        client
            .conn
            .send_datagram(encode_frame(&frame).expect("encode").into())
            .expect("send announcement");
        tokio::time::sleep(Duration::from_millis(200)).await;

        for len in [40, 576, 1024] {
            send_new_epoch(&mut client, len);
        }
        let delivered = settled_tun_outbound(&tun, 3, Duration::from_secs(5)).await;
        assert_eq!(
            delivered.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![40, 576, 1024],
            "the announced epoch flows"
        );
        tun.inject_inbound(sized_tcp(RATE_PEER, client.assigned_ip, 300));
        let frame = decode_frame(&next_downlink(&client.conn).await).expect("a v1 frame");
        assert_eq!(frame.epoch, 1, "the downlink follows the announced epoch");
        assert_eq!(
            client
                .session
                .open_response(&frame)
                .expect("opens under epoch 1")
                .len(),
            300
        );
    }

    /// The exit acknowledges an announced epoch as soon as its bootstrap
    /// frame arrives, with one cover frame sealed under it, so a client whose
    /// downlink is idle (an upload) still learns the exit moved.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bound_connection_acknowledges_an_announced_epoch_without_user_traffic() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let mut client = data_client(&exit, |_| dated_wallet(warrenguard_config::unix_now())).await;
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        client
            .session
            .rekey(&exit.exit_pub, &mut rng)
            .expect("client rekey");
        let announce = encode_control(&WarrenControlMessage::SessionRekey {
            new_encapsulated_key: client.session.encapsulated_key(),
            new_epoch: 1,
        })
        .expect("encode announcement");
        let frame = client
            .session
            .seal_pending_old_epoch(&announce, 1)
            .expect("seal under epoch 0");
        client
            .conn
            .send_datagram(encode_frame(&frame).expect("encode").into())
            .expect("send announcement");
        let bootstrap = client.session.seal(&[], 1, 2).expect("bootstrap");
        client
            .conn
            .send_datagram(encode_frame(&bootstrap).expect("encode").into())
            .expect("send bootstrap");

        let ack = decode_frame(&next_downlink(&client.conn).await).expect("a v1 frame");
        assert_eq!(ack.epoch, 1, "sealed under the announced epoch");
        assert_eq!(
            client
                .session
                .open_response(&ack)
                .expect("opens under epoch 1"),
            vec![DAITA_DUMMY_FIRST_BYTE],
            "a cover frame every client already drops"
        );
        assert!(
            settled_tun_outbound(&tun, 0, Duration::from_millis(300))
                .await
                .is_empty()
        );
    }

    /// A client from before session binding sends empty frames too (its
    /// `/v2` pings), and must keep receiving exactly what it did: an unbound
    /// connection is never answered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_unbound_connection_never_gets_an_epoch_acknowledgement() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let client = data_client(&exit, |_| WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x5D; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
        let empty = client.session.seal(&[], 0, 1).expect("empty frame");
        client
            .conn
            .send_datagram(encode_frame(&empty).expect("encode").into())
            .expect("send");
        assert!(
            tokio::time::timeout(Duration::from_millis(500), client.conn.read_datagram())
                .await
                .is_err(),
            "nothing comes back to a legacy client"
        );
    }

    /// `/v2` counterpart of the relay injection: the relay's own X-Wing
    /// session never reaches the cache of a bound connection.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_a_relay_session_on_a_bound_connection_never_takes_the_downlink() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let client = pq_data_client_with(
            tun.clone(),
            |ctx| ctx,
            |_| dated_wallet(warrenguard_config::unix_now()),
        )
        .await;
        client.send_data(1, &client.packet(51_010));
        assert_eq!(
            settled_tun_outbound(&tun, 1, Duration::from_secs(5))
                .await
                .len(),
            1
        );

        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let relay = warrenguard_multihop::PqClientSession::new(
            &client.recipient,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            &mut rng,
        )
        .expect("the relay's own PQ session");
        client.send(
            &relay
                .seal_setup(&[DAITA_DUMMY_FIRST_BYTE; 64], 0, 0)
                .expect("relay seal"),
        );
        client.send(
            &relay
                .seal_setup(&client.packet(51_011), 0, 1)
                .expect("relay seal"),
        );
        assert!(
            settled_tun_outbound(&tun, 0, Duration::from_secs(1))
                .await
                .is_empty(),
            "SECURITY: the relay's uplink must never leave the exit as the client"
        );

        for len in [40, 576, 1024] {
            tun.inject_inbound(sized_tcp(RATE_PEER, client.assigned, len));
            let frame = decode_frame_v2(&next_downlink(&client.conn).await).expect("a v2 frame");
            assert!(
                relay.open_response(&frame).is_err(),
                "SECURITY: the client's downlink must not open under the relay's session"
            );
            assert_eq!(
                client
                    .session
                    .open_response(&frame)
                    .expect("still sealed to the client")
                    .len(),
                len
            );
        }
        client.harness.accept_task.abort();
    }

    /// `/v2` rekey on a bound connection: announcement under epoch 0, then
    /// the bootstrap ping carrying the new epoch's ML-KEM ciphertext, then
    /// data. Without the announcement the ping builds nothing.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_a_bound_connection_takes_a_new_epoch_only_once_the_client_announced_it() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let mut client = pq_data_client_with(
            tun.clone(),
            |ctx| ctx,
            |_| dated_wallet(warrenguard_config::unix_now()),
        )
        .await;
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        client
            .session
            .rekey(&client.recipient, &mut rng)
            .expect("client rekey");
        let ping = client.session.seal_setup(&[], 1, 10).expect("ping");
        client.send(&ping);
        client.send(
            &client
                .session
                .seal(&client.packet(51_020), 1, 11)
                .expect("seal"),
        );
        assert!(
            settled_tun_outbound(&tun, 0, Duration::from_secs(1))
                .await
                .is_empty(),
            "an epoch the client never announced is dropped, ping included"
        );

        let announce = encode_control(&WarrenControlMessage::SessionRekey {
            new_encapsulated_key: client.session.encapsulated_key(),
            new_epoch: 1,
        })
        .expect("encode announcement");
        client.send(
            &client
                .session
                .seal_pending_old_epoch(&announce, 12)
                .expect("seal under epoch 0"),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.send(&client.session.seal_setup(&[], 1, 13).expect("ping"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.send(
            &client
                .session
                .seal(&client.packet(51_021), 1, 14)
                .expect("seal"),
        );
        assert_eq!(
            settled_tun_outbound(&tun, 1, Duration::from_secs(5))
                .await
                .len(),
            1,
            "the announced epoch flows once its ping established it"
        );
        tun.inject_inbound(sized_tcp(RATE_PEER, client.assigned, 300));
        // The ping was answered with a cover frame first: skip it.
        let (frame, plaintext) = loop {
            let frame = decode_frame_v2(&next_downlink(&client.conn).await).expect("a v2 frame");
            let plaintext = client
                .session
                .open_response(&frame)
                .expect("opens under epoch 1");
            if plaintext != [DAITA_DUMMY_FIRST_BYTE] {
                break (frame, plaintext);
            }
        };
        assert_eq!(frame.epoch, 1, "the downlink follows the announced epoch");
        assert_eq!(plaintext.len(), 300);
        client.harness.accept_task.abort();
    }

    /// A data frame a relay captured on a bound connection, replayed once the
    /// exit's session cache forgot its session (here an idle connection's
    /// current epoch), is still a replay: the cache rebuilds an identical
    /// session, but the window that recorded the frame lives as long as the
    /// connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bound_frame_replayed_after_the_cache_forgot_its_session_never_reaches_the_tun() {
        let _replays = REPLAY_COUNTER.lock().await;
        let tun = warrenguard_transport_core::FakeTun::new();
        let exit = spawn_rate_limited_exit(None, tun.clone(), None);
        let client = data_client(&exit, |_| dated_wallet(warrenguard_config::unix_now())).await;
        let captured = encode_frame(
            &client
                .session
                .seal(&sized_tcp(client.assigned_ip, RATE_PEER, 100), 0, 1)
                .expect("seal"),
        )
        .expect("encode");
        client
            .conn
            .send_datagram(captured.clone().into())
            .expect("send");
        assert_eq!(
            settled_tun_outbound(&tun, 1, Duration::from_secs(5))
                .await
                .len(),
            1,
            "the original frame flows"
        );

        tokio::time::sleep(SESSION_CACHE_TTL + Duration::from_secs(1)).await;
        client
            .conn
            .send_datagram(captured.into())
            .expect("replay on the same connection");
        assert!(
            settled_tun_outbound(&tun, 0, Duration::from_secs(1))
                .await
                .is_empty(),
            "SECURITY: a replayed frame must never reach the TUN twice"
        );
        end_pump_holding_the_counter(&client.conn).await;
    }

    /// Close `conn` and wait for its rx pump to end, which publishes its
    /// replays to the node-wide block, so they land while the caller still
    /// holds [`REPLAY_COUNTER`] rather than at the runtime's shutdown.
    async fn end_pump_holding_the_counter(conn: &quinn::Connection) {
        conn.close(0u32.into(), b"done");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    /// `/v2` counterpart, on the epoch a rekey left: a frame of the previous
    /// epoch that carries its ML-KEM ciphertext rebuilds the session once the
    /// cache dropped it, and must still be refused as a replay while the
    /// connection keeps that key in its accepted set.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_an_old_epoch_frame_replayed_after_the_cache_forgot_it_never_reaches_the_tun() {
        let _replays = REPLAY_COUNTER.lock().await;
        let tun = warrenguard_transport_core::FakeTun::new();
        let mut client = pq_data_client_with(
            tun.clone(),
            |ctx| ctx,
            |_| dated_wallet(warrenguard_config::unix_now()),
        )
        .await;
        let captured = client
            .session
            .seal_setup(&client.packet(51_030), 0, 1)
            .expect("seal under epoch 0");
        client.send(&captured);
        assert_eq!(
            settled_tun_outbound(&tun, 1, Duration::from_secs(5))
                .await
                .len(),
            1,
            "the original frame flows"
        );

        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        client
            .session
            .rekey(&client.recipient, &mut rng)
            .expect("client rekey");
        let announce = encode_control(&WarrenControlMessage::SessionRekey {
            new_encapsulated_key: client.session.encapsulated_key(),
            new_epoch: 1,
        })
        .expect("encode announcement");
        client.send(
            &client
                .session
                .seal_pending_old_epoch(&announce, 2)
                .expect("seal under epoch 0"),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.send(&client.session.seal_setup(&[], 1, 3).expect("ping"));

        tokio::time::sleep(SESSION_CACHE_TTL + Duration::from_secs(1)).await;
        client.send(&captured);
        assert!(
            settled_tun_outbound(&tun, 0, Duration::from_secs(1))
                .await
                .is_empty(),
            "SECURITY: a previous-epoch frame must never reach the TUN twice"
        );
        end_pump_holding_the_counter(&client.conn).await;
        client.harness.accept_task.abort();
    }

    /// `/v2` counterpart of the epoch acknowledgement: the bootstrap ping
    /// carries the new epoch's ML-KEM ciphertext, and its answer is the
    /// exit's first frame under that epoch.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pq_a_bound_connection_acknowledges_an_announced_epoch_without_user_traffic() {
        let tun = warrenguard_transport_core::FakeTun::new();
        let mut client = pq_data_client_with(
            tun.clone(),
            |ctx| ctx,
            |_| dated_wallet(warrenguard_config::unix_now()),
        )
        .await;
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        client
            .session
            .rekey(&client.recipient, &mut rng)
            .expect("client rekey");
        let announce = encode_control(&WarrenControlMessage::SessionRekey {
            new_encapsulated_key: client.session.encapsulated_key(),
            new_epoch: 1,
        })
        .expect("encode announcement");
        client.send(
            &client
                .session
                .seal_pending_old_epoch(&announce, 1)
                .expect("seal under epoch 0"),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.send(&client.session.seal_setup(&[], 1, 2).expect("ping"));

        let ack = decode_frame_v2(&next_downlink(&client.conn).await).expect("a v2 frame");
        assert_eq!(ack.epoch, 1, "sealed under the announced epoch");
        assert_eq!(
            client
                .session
                .open_response(&ack)
                .expect("opens under epoch 1"),
            vec![DAITA_DUMMY_FIRST_BYTE]
        );
        assert!(
            settled_tun_outbound(&tun, 0, Duration::from_millis(300))
                .await
                .is_empty()
        );
        client.harness.accept_task.abort();
    }

    /// A captured dated setup frame, presented again once the exit's session
    /// cache forgot the session it built, is refused as replayed: no address,
    /// no device slot, and the relay sees the same opaque close as any
    /// refusal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_captured_dated_setup_replayed_after_the_cache_forgot_it_is_refused() {
        let exit = spawn_terminating_exit(None, v4_alloc());
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let session = ClientSession::new(
            &exit.exit_pub,
            ExitId::from_bytes(ANTI_ORACLE_EXIT_ID),
            &mut rng,
        )
        .expect("HPKE setup");
        let plaintext =
            encode_control(&dated_wallet(warrenguard_config::unix_now())).expect("encode");
        let bytes = encode_frame(&session.seal(&plaintext, 0, 0).expect("seal")).expect("encode");

        let (first, _endpoint, original) = setup_bytes_roundtrip(&exit, &session, &bytes).await;
        assert!(
            matches!(first, Some(WarrenControlMessage::IpAssign { .. })),
            "the original setup is admitted, got {first:?}"
        );
        drop(original);
        tokio::time::sleep(SESSION_CACHE_TTL + Duration::from_secs(1)).await;

        let replayed_before = crate::metrics::setup_freshness_snapshot()
            .count(crate::metrics::SetupFreshnessResult::Replayed);
        let (second, _endpoint, replay) = setup_bytes_roundtrip(&exit, &session, &bytes).await;
        assert_eq!(
            second,
            Some(setup_refused(
                warrenguard_multihop::SetupRefusalCode::Replayed
            )),
            "SECURITY: a setup frame is not a reusable credential"
        );
        assert_opaque_close(
            tokio::time::timeout(Duration::from_secs(5), replay.closed())
                .await
                .ok(),
        );
        assert!(
            crate::metrics::setup_freshness_snapshot()
                .count(crate::metrics::SetupFreshnessResult::Replayed)
                > replayed_before
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dated_setup_too_far_from_the_exit_clock_is_refused_either_way() {
        let exit = spawn_terminating_exit(None, v4_alloc());
        let now = warrenguard_config::unix_now();
        for at in [now - 600, now + 600] {
            let (detail, close) = client_setup_roundtrip(&exit, |_| dated_wallet(at)).await;
            assert_eq!(
                detail,
                Some(setup_refused(
                    warrenguard_multihop::SetupRefusalCode::ClockSkew
                )),
                "a request dated {}s from the exit's clock",
                i128::from(at) - i128::from(now)
            );
            assert_opaque_close(close);
        }
        // Not earlier than `now`: a setup dated before this just-started
        // exit's start is refused by the restart floor.
        let (_live, _) = client_setup_admitted(&exit, dated_wallet(now)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dated_wallet_request_proves_possession_under_v3_and_is_never_answered_rejected() {
        let account = SigningKey::from_bytes(&[0x11; 32]);
        let account_pubkey = account.verifying_key().to_bytes();
        let exit_id = ExitId::from_bytes(ANTI_ORACLE_EXIT_ID);
        let now = warrenguard_config::unix_now();
        let request = |pop_sig| WarrenControlMessage::IpRequestDated {
            prefer_ipv4: None,
            client_pubkey: Some(account_pubkey),
            wants_ipv6: false,
            pop_sig,
            wants_daita: false,
            client_unix_secs: now,
        };
        let exit = spawn_terminating_exit(Some(allowlist_with(&[account_pubkey])), v4_alloc());

        let (detail, close) = client_setup_roundtrip(&exit, |session| {
            request(Some(warrenguard_multihop::sign_pop(
                &account,
                &exit_id,
                &session.encapsulated_key(),
            )))
        })
        .await;
        assert_eq!(
            detail,
            Some(setup_refused(
                warrenguard_multihop::SetupRefusalCode::Unspecified
            )),
            "a /v2 signature does not prove a dated request, and the refusal is never the plain \
             Rejected that reads as an exit predating the dated request"
        );
        assert_opaque_close(close);

        let (detail, _) = client_setup_roundtrip(&exit, |session| {
            request(Some(warrenguard_multihop::sign_pop_v3(
                &account,
                &exit_id,
                &session.encapsulated_key(),
                now + 1,
            )))
        })
        .await;
        assert_eq!(
            detail,
            Some(setup_refused(
                warrenguard_multihop::SetupRefusalCode::Unspecified
            )),
            "a /v3 signature over another time does not verify"
        );

        let (detail, close) = client_setup_roundtrip(&exit, |session| {
            request(Some(warrenguard_multihop::sign_pop_v3(
                &account,
                &exit_id,
                &session.encapsulated_key(),
                now,
            )))
        })
        .await;
        assert!(
            matches!(detail, Some(WarrenControlMessage::IpAssign { .. })),
            "the /v3 proof over the request's own time admits, got {detail:?}"
        );
        assert!(close.is_none(), "an admitted connection stays open");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_dated_token_request_learns_why_and_never_reads_rejected() {
        let exit = spawn_terminating_exit_v7(
            v4_alloc(),
            Arc::new(FakeMhAdmitter {
                deny: true,
                rate: None,
            }),
        );
        let (detail, close) =
            client_setup_roundtrip(&exit, |_| WarrenControlMessage::IpRequestV7Dated {
                prefer_ipv4: Some([0, 0, 0, 0]),
                wants_ipv6: false,
                session_tokens: vec![a_session_token(0x51)],
                wants_daita: false,
                client_unix_secs: warrenguard_config::unix_now(),
            })
            .await;
        assert_eq!(
            detail,
            Some(WarrenControlMessage::TokenRejected {
                reason_code: warrenguard_multihop::TokenRejectCode::Unspecified.code()
            })
        );
        assert_opaque_close(close);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn require_bound_refuses_legacy_setups_with_the_answer_they_read_and_admits_dated_ones() {
        let exit = spawn_exit_with_binding(SessionBindingPolicy::RequireBound);
        let legacy_wallet = WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x5D; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let (detail, close) = client_setup_roundtrip(&exit, |_| legacy_wallet.clone()).await;
        assert_eq!(detail, Some(WarrenControlMessage::Rejected));
        assert_opaque_close(close);

        let (detail, _) =
            client_setup_roundtrip(&exit, |_| detailed_request(a_session_token(0x52))).await;
        assert_eq!(
            detail,
            Some(WarrenControlMessage::TokenRejected {
                reason_code: warrenguard_multihop::TokenRejectCode::Unspecified.code()
            }),
            "a legacy detailed token request gets the refusal it decodes"
        );

        let (_live, _) =
            client_setup_admitted(&exit, dated_wallet(warrenguard_config::unix_now())).await;

        let accepting = spawn_exit_with_binding(SessionBindingPolicy::AcceptLegacy);
        let (_legacy, _) = client_setup_admitted(&accepting, legacy_wallet).await;
    }

    /// With legacy setups refused, a setup that presents neither a token nor
    /// a route is turned away before any allowlist is read, here on an exit
    /// that has none (which would otherwise admit it), and a wallet's is
    /// counted retired. A token setup still reaches the token arm.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn refused_legacy_setups_never_reach_the_allowlist_and_token_setups_still_do_their_own() {
        let exit =
            spawn_exit_with_ctx(|ctx| ctx.with_legacy_setup_policy(LegacySetupPolicy::Refuse));
        let retired_before =
            crate::metrics::admission_snapshot().count(SetupAdmission::WalletRetired);

        let (detail, close) =
            client_setup_roundtrip(&exit, |_| dated_wallet(warrenguard_config::unix_now())).await;
        assert_eq!(
            detail,
            Some(setup_refused(
                warrenguard_multihop::SetupRefusalCode::Unspecified
            ))
        );
        assert_opaque_close(close);
        assert!(
            crate::metrics::admission_snapshot().count(SetupAdmission::WalletRetired)
                > retired_before,
            "a refused wallet setup is counted retired"
        );

        let keyless = WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let (detail, close) = client_setup_roundtrip(&exit, |_| keyless.clone()).await;
        assert_eq!(
            detail,
            Some(WarrenControlMessage::Rejected),
            "an exit without an allowlist must not read a keyless setup as permissive"
        );
        assert_opaque_close(close);

        let (detail, _) =
            client_setup_roundtrip(&exit, |_| detailed_request(a_session_token(0x53))).await;
        assert_eq!(
            detail,
            Some(WarrenControlMessage::TokenRejected {
                reason_code: warrenguard_multihop::TokenRejectCode::Unspecified.code()
            }),
            "a token setup is decided by the token arm, never by the legacy policy"
        );

        let gated = spawn_exit_with_ctx(|ctx| ctx);
        let (_admitted, _) = client_setup_admitted(&gated, keyless).await;
    }

    // ---- seal floor (the suite a setup was sealed with) ----

    fn seal_count(suite: KemSuite, result: crate::metrics::SetupSealResult) -> u64 {
        crate::metrics::setup_seal_snapshot().count(suite, result)
    }

    /// At a post-quantum floor a classical `/v1` setup is refused before
    /// admission, through the sealed detail and the opaque close: a dated
    /// request learns the seal-suite reason, a legacy one the plain refusal it
    /// already reads.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_pq_seal_floor_refuses_classical_setups_with_the_answer_they_read() {
        let exit = spawn_exit_with_ctx(|ctx| ctx.with_min_seal_suite(KemSuite::XWing768));
        let below_before = seal_count(KemSuite::Dhkem, crate::metrics::SetupSealResult::BelowFloor);

        let (detail, close) =
            client_setup_roundtrip(&exit, |_| dated_wallet(warrenguard_config::unix_now())).await;
        assert_eq!(
            detail,
            Some(setup_refused(
                warrenguard_multihop::SetupRefusalCode::SealSuiteBelowFloor
            ))
        );
        assert_opaque_close(close);

        let legacy_wallet = WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x5D; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let (detail, close) = client_setup_roundtrip(&exit, |_| legacy_wallet.clone()).await;
        assert_eq!(detail, Some(WarrenControlMessage::Rejected));
        assert_opaque_close(close);

        assert!(
            seal_count(KemSuite::Dhkem, crate::metrics::SetupSealResult::BelowFloor)
                >= below_before + 2,
            "every refused classical setup is counted"
        );
    }

    /// The default floor accepts the classical seal, so nothing changes until
    /// an operator raises it, and each accepted setup is counted by suite.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_default_seal_floor_admits_a_classical_setup_and_counts_it() {
        let exit = spawn_exit_with_binding(SessionBindingPolicy::AcceptLegacy);
        let accepted_before =
            seal_count(KemSuite::Dhkem, crate::metrics::SetupSealResult::Accepted);
        let (_live, _) =
            client_setup_admitted(&exit, dated_wallet(warrenguard_config::unix_now())).await;
        assert!(
            seal_count(KemSuite::Dhkem, crate::metrics::SetupSealResult::Accepted)
                > accepted_before
        );
    }

    /// At a post-quantum floor an X-Wing `/v2` setup is admitted and counted.
    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_pq_seal_floor_admits_an_xwing_setup_and_counts_it() {
        let exit = spawn_terminating_exit_pq_at_floor(None, v4_alloc(), KemSuite::XWing768);
        let accepted_before = seal_count(
            KemSuite::XWing768,
            crate::metrics::SetupSealResult::Accepted,
        );
        let request = WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let detail = client_setup_roundtrip_pq(&exit, request).await;
        assert!(
            matches!(detail, Some(WarrenControlMessage::IpAssign { .. })),
            "expected a sealed IpAssign reply, got {detail:?}"
        );
        assert!(
            seal_count(
                KemSuite::XWing768,
                crate::metrics::SetupSealResult::Accepted
            ) > accepted_before
        );
    }
}
