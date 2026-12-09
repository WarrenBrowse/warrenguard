//! Warren multi-hop control messages.
//!
//! Control messages travel as the **plaintext** carried inside a
//! [`crate::WarrenMultihopFrame`] envelope: the HPKE seal/open layer is
//! transparent to this module. A control plaintext is identified by a
//! reserved first byte ([`CONTROL_FIRST_BYTE`] = `0xC0`) which is
//! distinct from every value the rx-side dispatch already recognises:
//!
//! - `0x40 ..= 0x4F` - IPv4 packet (nibble `4`)
//! - `0x60 ..= 0x6F` - IPv6 packet (nibble `6`)
//! - `0xFF` - DAITA dummy
//!
//! See `.planning/session-aa-multi-hop-ip-nego-design.md` for the
//! end-to-end protocol design. This module owns the wire format **only**.
//!
//! ## Wire layout
//!
//! ```text
//! +--------+--------+--------+----...---+
//! | 0xC0   | 0x03   | payload (postcard-encoded `WarrenControlMessage`)
//! +--------+--------+--------+----...---+
//!   marker  version
//! ```
//!
//! Frozen for `/v3`. Any incompatible change must bump the version byte
//! (see [`CONTROL_VERSION_V3`]) and live in a separate module per the
//! Warren versioning doctrine. The earlier version bytes are retired and a
//! receiver MUST reject them (`UnsupportedVersion`) rather than guess which
//! schema the sender meant. Clients and exits are always redeployed together
//! (pre-production doctrine), so there is no dual-stack decode path: a version
//! mismatch means a stale binary and must fail loudly.

use serde::{Deserialize, Serialize};
use warrenguard_wire::SessionToken;

/// Reserved plaintext first byte that signals a Warren control message.
///
/// Chosen outside every value the rx-side IP / DAITA dispatch already
/// matches (`0x40..=0x4F` for IPv4, `0x60..=0x6F` for IPv6, `0xFF` for
/// DAITA dummies). A single-byte compare is enough to route the
/// plaintext at the rx-side pump.
pub const CONTROL_FIRST_BYTE: u8 = 0xC0;

/// Control protocol version byte. `0x03` for the current layout
/// (proof-of-possession slot on `IpRequest`, sealed `Rejected` reply, and the
/// DAITA capability echo: `wants_daita` on the requests, `daita_spec` on
/// `IpAssign`). A breaking change must bump this value.
///
/// `0x01` and `0x02` are retired and never decoded: a peer speaking either one
/// cannot express whether the traffic-analysis defense is running, and a
/// silently-undefended session is exactly the failure this version exists to
/// make impossible.
pub const CONTROL_VERSION_V3: u8 = 0x03;

/// Errors emitted by [`try_decode_control`] and [`encode_control`].
///
/// Distinct from `MultihopError` because control messages live in the
/// plaintext **after** the HPKE open succeeds, so the rejection paths
/// are different (no replay window, no version-byte aliasing with the
/// frame's HPKE version, etc.).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ControlError {
    /// A route anchor registration that would need more than
    /// [`ROUTE_ANCHOR_MAX_PARTS`] parts.
    #[error("route anchor registration too large for {ROUTE_ANCHOR_MAX_PARTS} parts")]
    TooManyParts,

    /// The plaintext started with [`CONTROL_FIRST_BYTE`] but was shorter
    /// than the 2-byte header (marker + version). Treated as malformed
    /// since a legitimate sender always emits at least these two bytes.
    #[error("control plaintext too short: got {got} bytes, need at least 2 for marker + version")]
    TooShort {
        /// Length of the plaintext that was passed to the decoder.
        got: usize,
    },

    /// The version byte did not match the build's expected value
    /// ([`CONTROL_VERSION_V3`]). Receivers MUST drop the frame and
    /// MAY log a warning so the operator can detect a peer running
    /// an incompatible Warren build.
    #[error("unsupported control version: got 0x{got:02x}, expected 0x{expected:02x}")]
    UnsupportedVersion {
        /// Version byte read from the plaintext (second byte after the
        /// marker).
        got: u8,
        /// Version byte required by this build.
        expected: u8,
    },

    /// The payload decoded to a valid message but was followed by
    /// unexpected trailing bytes. Rejected to keep the wire encoding
    /// unambiguous (one plaintext = exactly one control message).
    #[error("trailing bytes after a valid control message")]
    TrailingBytes,

    /// Postcard decoder rejected the payload (truncation, schema mismatch,
    /// or an over-budget field). Includes the original postcard error
    /// for diagnostics.
    #[error("postcard decode of control payload failed: {0}")]
    Decode(#[from] postcard::Error),
}

/// Ed25519 proof-of-possession signature carried on the wire as 64 raw
/// bytes (no length prefix). Newtype because serde has no built-in
/// `[u8; 64]` impls; the manual impl serialises as a fixed 64-tuple so
/// postcard emits exactly the 64 signature bytes, deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopSignature(pub [u8; 64]);

impl Serialize for PopSignature {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(64)?;
        for byte in &self.0 {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for PopSignature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SigVisitor;
        impl<'de> serde::de::Visitor<'de> for SigVisitor {
            type Value = PopSignature;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("64 raw Ed25519 signature bytes")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 64];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                Ok(PopSignature(out))
            }
        }
        deserializer.deserialize_tuple(64, SigVisitor)
    }
}

/// Warren multi-hop control messages exchanged between client and exit
/// over the same HPKE-sealed datagram channel that carries IP packets.
///
/// Single `/v3` format (pre-production: client + exit are always rebuilt
/// and redeployed together, so the message carries every field directly
/// instead of accumulating append-only variants). A future genuine wire
/// break bumps [`CONTROL_VERSION_V3`].
///
/// The only secret a message carries is its session tokens, and `==` compares
/// each of those in constant time (see [`SessionToken`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WarrenControlMessage {
    /// Client -> exit. Asks the exit to allocate a tunnel IP.
    IpRequest {
        /// Optional client IPv4 preference. `None` = "give me anything".
        /// **Advisory only** - the exit MAY override.
        prefer_ipv4: Option<[u8; 4]>,
        /// 32-byte Ed25519 verifying-key bytes. When `Some`, the exit's
        /// allocator serves a **sticky** IP across reconnects (keyed on the
        /// pubkey) and the allowlist gate authorises the client by it.
        /// `None` = fresh, non-sticky allocation (and, in strict allowlist
        /// mode, rejected). The mapping lives only in the exit's in-memory
        /// allocator - no disk persistence of client identifiers.
        client_pubkey: Option<[u8; 32]>,
        /// `true` ⇒ the client wants a dual-stack IPv6 alongside the IPv4.
        /// The exit MAY still answer with `ipv6: None` in [`Self::IpAssign`]
        /// (it could not serve v6); the client then stays v4-only, the
        /// firewall keeps native v6 blocked (no leak), AND the client
        /// surfaces the gap ("IPv6 unavailable on this exit") rather than
        /// degrading silently. The *presence* of `ipv6` in the reply is the
        /// capability echo - no separate version/bitmask needed.
        wants_ipv6: bool,
        /// Proof of possession of `client_pubkey`'s private key: an
        /// Ed25519 signature over [`crate::pop_signing_message`]
        /// (domain-separated context || exit_id || the session's HPKE
        /// `encapsulated_key`). Required (alongside `client_pubkey`) in
        /// strict allowlist mode; without it a relay that merely KNOWS an
        /// allowlisted pubkey could obtain egress. Freshness comes from
        /// the per-session `encapsulated_key`; intra-session replay is
        /// covered by the session-scoped anti-replay window.
        pop_sig: Option<PopSignature>,
        /// `true` ⇒ the client wants the traffic-analysis defense (DAITA) on
        /// this session. The exit answers with [`Self::IpAssign::daita_spec`]:
        /// `Some(spec)` when it granted the defense (and the client MUST drive
        /// that machine on its uplink), `None` when it could not. Same
        /// capability-echo contract as `wants_ipv6`: a client that asked and
        /// got `None` knows the defense is NOT running and surfaces that,
        /// rather than padding nothing while believing it is protected.
        wants_daita: bool,
    },

    /// Exit -> client. Authoritative IP allocation, sent over the reliable
    /// setup stream. `ipv6` is `Some` **iff** the exit actually granted a
    /// dual-stack v6 - so its presence is the capability echo: a client
    /// that asked for v6 (`wants_ipv6`) but got `ipv6: None` knows the exit
    /// could not serve it and surfaces that instead of silently going
    /// v4-only. `daita_spec` carries the same contract for the
    /// traffic-analysis defense.
    IpAssign {
        /// Allocated host IPv4 address.
        ipv4: [u8; 4],
        /// IPv4 subnet prefix length (e.g. 24 for a `/24`).
        prefix_len: u8,
        /// IPv4 subnet gateway (also the exit-side TUN address).
        gateway_ipv4: [u8; 4],
        /// Allocated host IPv6 (`fdcc:f:1::x`), or `None` when the exit did
        /// not grant v6.
        ipv6: Option<[u8; 16]>,
        /// IPv6 subnet prefix length (e.g. 64). Ignored when `ipv6` is `None`.
        prefix_len_v6: u8,
        /// IPv6 subnet gateway (`fdcc:f:1::1`), or `None` when no v6.
        gateway_ipv6: Option<[u8; 16]>,
        /// The maybenot machine the exit sampled for THIS session, or `None`
        /// when it did not grant the defense (client did not ask, or the exit
        /// runs no pool). `Some` is the exit's commitment that it is driving
        /// the defense on its downlink; the client drives the same spec on its
        /// uplink. Its absence is the honest "DAITA is not running here"
        /// signal, which the client must surface rather than pad nothing.
        daita_spec: Option<warrenguard_wire::DaitaConfig>,
    },

    /// Exit -> client. The pool is exhausted. The client SHOULD terminate
    /// the session and surface the error to the operator.
    IpExhausted,

    /// Exit -> client. The setup was definitively refused by policy
    /// (pubkey not allowlisted, or the proof of possession is missing or
    /// invalid). Sent HPKE-sealed over the setup stream BEFORE the exit
    /// closes the connection, so the CLIENT learns the cause while the
    /// relay (the exit's TLS peer, hostile by model) only observes one
    /// opaque close code with empty reason bytes and cannot distinguish
    /// rejection causes (anti subscription-status oracle).
    Rejected,

    /// Exit -> client, **mid-session**. The exit is being drained for
    /// maintenance (ADR 36): it advises every connected client to migrate
    /// to another exit now, before it hard-closes at the deadline. Unlike
    /// the setup-only variants above, this is sent over the data-plane
    /// (sealed datagram) during the pump phase. It names no destination:
    /// the client re-selects from its signed, roster-authorised relay
    /// list, so a hostile exit cannot use this to herd users onto an
    /// attacker node (it can only make them leave, which it could already
    /// do by closing the connection).
    ExitDraining {
        /// Absolute Unix epoch seconds after which the exit hard-closes
        /// still-connected clients. Absolute (not "grace remaining") so a
        /// periodic re-send carries a stable, idempotent value.
        deadline_unix_secs: u64,
        /// Opaque reason (`0` = maintenance). Carries no per-user
        /// information; surfaced to the operator/telemetry, never logged
        /// against a client identity.
        reason_code: u8,
    },

    /// Client -> exit, **v7 anonymous admission** (Privacy Pass). It
    /// replaces the
    /// [`Self::IpRequest`] `client_pubkey` + `pop_sig` subscription proof with
    /// a stack of Privacy Pass [session tokens](warrenguard_wire::SessionToken)
    /// the exit verifies OFFLINE and spends anonymously, so the exit never
    /// learns the wallet. Appended as a distinct enum variant so the existing
    /// `/v2` layout (and its golden vectors) is byte-for-byte untouched: a
    /// v7-capable exit accepts both, an old exit rejects this variant loudly.
    IpRequestV7 {
        /// Optional client IPv4 preference (advisory), as in [`Self::IpRequest`].
        prefer_ipv4: Option<[u8; 4]>,
        /// `true` ⇒ the client wants a dual-stack IPv6 (same semantics and
        /// capability-echo contract as [`Self::IpRequest::wants_ipv6`]).
        wants_ipv6: bool,
        /// The subscription proof: a non-empty stack of Privacy Pass tokens
        /// (current epoch first, then a lookahead for epoch rollover). The
        /// exit verifies token[0] offline, spends its serial, and keys the
        /// sticky allocation + session registry by that anonymous serial
        /// (pubkey-shaped) instead of a wallet pubkey.
        session_tokens: Vec<SessionToken>,
        /// `true` ⇒ the client wants the traffic-analysis defense (same
        /// capability-echo contract as [`Self::IpRequest::wants_daita`]).
        wants_daita: bool,
    },

    /// Exit -> client. The setup was refused because the account is
    /// explicitly REVOKED (banned): its pubkey is on the exit's signed CRL,
    /// checked before the allowlist. Distinct from [`Self::Rejected`] (no
    /// active subscription / not enrolled, which the user fixes by renewing)
    /// so the client can surface a clear suspension message rather than a
    /// generic "not authorized". Like [`Self::Rejected`] it travels
    /// HPKE-sealed over the setup stream BEFORE the exit's single opaque
    /// close, so the relay (hostile by model) cannot tell a ban from any
    /// other rejection; only the client learns the cause.
    ///
    /// Appended as a distinct enum variant (postcard discriminant 6) so the
    /// existing `/v3` layout and its golden vectors stay byte-for-byte
    /// untouched: a client that predates this variant fails to decode it and
    /// safely falls back to the opaque-close `PolicyRefused` verdict (still
    /// fatal), while an updated client maps it to a suspension state.
    RejectedBanned {
        /// Opaque, product-defined ban-reason code. The engine never
        /// interprets it (same contract as [`Self::ExitDraining::reason_code`]):
        /// the deployer's control-plane assigns the meaning and the client
        /// maps the code to a localized message. `0` is the reserved
        /// "unspecified" default, so an exit with no reason data, or a client
        /// that does not recognize a newer code, degrades to a generic
        /// suspension message rather than failing. A plain `u8` (not a Rust
        /// enum) keeps the wire forward-compatible: a code the client has never
        /// seen still decodes cleanly and falls back to the generic message,
        /// instead of failing the whole control-message decode. It carries a
        /// coarse category only, never free text: the human-readable reason
        /// never leaves the control-plane API (no-log), and the sealed code is
        /// invisible to the hostile relay (anti-oracle).
        reason_code: u8,
    },

    /// Client -> exit, setup stream, **route admission** (discriminant 7). A
    /// route session admitted against the device's live anchored main session
    /// instead of a token of its own: it carries no token, no wallet key and
    /// no proof of possession, only `route_locator`, the anchor secret sealed
    /// to the control plane with this exit's id as associated data (see
    /// [`crate::route_admission`]). The exit hands the locator to its deployer's
    /// route admitter and never opens it. A deployed exit that predates the
    /// variant decodes nothing and answers the sealed [`Self::Rejected`].
    IpRequestRoute {
        /// Optional client IPv4 preference (advisory), as in [`Self::IpRequestV7`].
        prefer_ipv4: Option<[u8; 4]>,
        /// Dual-stack request, as in [`Self::IpRequestV7`].
        wants_ipv6: bool,
        /// The anchor secret sealed for this exit (81 bytes, fixed).
        route_locator: crate::route_admission::SealedToApi,
        /// Traffic-analysis defense request, as in [`Self::IpRequestV7`].
        wants_daita: bool,
    },

    /// Exit -> client, setup stream (discriminant 8). The route admission was
    /// refused; sent sealed before the same single opaque close every policy
    /// refusal uses, so the relay learns nothing. `reason_code` is a
    /// [`crate::route_admission::RouteRejectCode`] on the wire as a plain `u8`
    /// so an unknown code still decodes.
    RouteRejected {
        /// See [`crate::route_admission::RouteRejectCode`].
        reason_code: u8,
    },

    /// Client -> exit, **uplink datagram** on a main session (discriminant 9).
    /// Registers (or re-homes) the anchor: `sealed_anchor` is the anchor
    /// secret sealed with the serial of the token the main setup was admitted
    /// on as associated data. `session_token` is presented only after a
    /// `needs token` ack. A deployed exit drops every uplink control datagram,
    /// so an old exit simply never answers.
    RouteAnchorRequest {
        /// The anchor secret sealed to the control plane (81 bytes, fixed).
        sealed_anchor: crate::route_admission::SealedToApi,
        /// A fresh session token, only after a `needs token` ack. Boxed so
        /// the enum stays small; serde encodes a box as its content, so the
        /// wire is the raw token.
        session_token: Option<Box<SessionToken>>,
    },

    /// Exit -> client, **downlink datagram** on a main session (discriminant
    /// 10). The answer to a [`Self::RouteAnchorRequest`], or `lost` when the
    /// exit's renewal found the anchor gone. `status` is a
    /// [`crate::route_admission::RouteAnchorStatus`] as a plain `u8`;
    /// `max_routes` (postcard varint) is how many routes the anchor admits.
    RouteAnchorAck {
        /// See [`crate::route_admission::RouteAnchorStatus`].
        status: u8,
        /// Routes the anchor admits at most (meaningful when bound).
        max_routes: u16,
    },

    /// Exit -> client, **downlink datagram** on a route session (discriminant
    /// 11), sent before the exit closes it. `reason_code` is a
    /// [`crate::route_admission::RouteEndReason`] as a plain `u8`.
    RouteEnded {
        /// See [`crate::route_admission::RouteEndReason`].
        reason_code: u8,
    },

    /// Exit -> client, setup stream (discriminant 12). A wallet-signed
    /// [`Self::IpRequest`] was refused because the account already holds the
    /// deployer's maximum of simultaneous sessions, or because the deployer no
    /// longer admits wallet-signed sessions for it. Sealed before the same
    /// single opaque close as every policy refusal, so the relay cannot tell
    /// it from [`Self::Rejected`]; only the client learns the cause, and shows
    /// a device limit rather than a renew prompt.
    ///
    /// A client that predates the variant fails to decode it and falls back
    /// to the opaque close, which it reads as a fatal policy refusal.
    RejectedDeviceLimit,

    /// Client -> exit, **uplink datagram** on a session admitted on a token
    /// (discriminant 13). With no token: the client announces that it will
    /// refresh its lease at each epoch change, sent after every setup. With a
    /// token: a token of the current epoch, which the exit spends before
    /// moving the session's lease onto its serial (after a `due` ack). A
    /// deployed exit drops every uplink control datagram, so an old exit
    /// never answers and never asks.
    LeaseRefresh {
        /// A token of the current epoch, or `None` for the announcement.
        /// Boxed so the enum stays small; serde encodes a box as its
        /// content, so the wire is the raw token.
        session_token: Option<Box<SessionToken>>,
    },

    /// Exit -> client, **downlink datagram** on a session admitted on a token
    /// (discriminant 14): the answer to a [`Self::LeaseRefresh`], `due` when
    /// the session's lease belongs to a past epoch, or `expired` before the
    /// exit ends the session. `status` is a
    /// [`crate::LeaseRefreshStatus`] as a plain `u8`.
    LeaseRefreshAck {
        /// See [`crate::LeaseRefreshStatus`].
        status: u8,
    },

    /// Client -> exit, setup stream (discriminant 15). An
    /// [`Self::IpRequestV7`] from a client that decodes
    /// [`Self::TokenRejected`], with the same fields in the same order. An
    /// exit answers a refused `IpRequestV7Detailed` with `TokenRejected`,
    /// which says why, and a refused `IpRequestV7` with the plain
    /// [`Self::Rejected`]: a client that predates `TokenRejected` cannot
    /// decode it, reads the reply as a failed setup and presents the refused
    /// token again instead of the next one, so an exit sends it only to a
    /// client that asked for it.
    ///
    /// A deployed exit that predates the variant and admits by allowlist (every
    /// production exit) decodes nothing and answers the plain `Rejected`,
    /// which tells the client to present the same token to that exit as an
    /// `IpRequestV7`.
    IpRequestV7Detailed {
        /// As [`Self::IpRequestV7::prefer_ipv4`].
        prefer_ipv4: Option<[u8; 4]>,
        /// As [`Self::IpRequestV7::wants_ipv6`].
        wants_ipv6: bool,
        /// As [`Self::IpRequestV7::session_tokens`].
        session_tokens: Vec<SessionToken>,
        /// As [`Self::IpRequestV7::wants_daita`].
        wants_daita: bool,
    },

    /// Exit -> client, setup stream (discriminant 16). The answer to a
    /// refused [`Self::IpRequestV7Detailed`], sealed before the same single
    /// opaque close as every policy refusal. Every reason code seals to the
    /// same length, so the relay learns nothing of the reason; the reply is
    /// one byte longer than the plain [`Self::Rejected`], which tells the
    /// relay that the client asked for the reason.
    /// `reason_code` is a [`crate::TokenRejectCode`] as a plain `u8` so an
    /// unknown code still decodes.
    TokenRejected {
        /// See [`crate::TokenRejectCode`].
        reason_code: u8,
    },

    /// Client -> exit, setup stream (discriminant 17). A dated
    /// [`Self::IpRequest`]: the same fields in the same order, then the
    /// client's wall clock. `pop_sig` is the `/v3` proof of possession
    /// ([`crate::pop_signing_message_v3`]), which covers the time.
    ///
    /// An exit that decodes it binds the connection's data plane to the
    /// setup's session (see [`Self::SessionRekey`]), refuses a time further
    /// than [`crate::SETUP_CLOCK_SKEW_SECS`] from its own clock, refuses a
    /// setup key it already saw, and never answers it with the plain
    /// [`Self::Rejected`] (it uses [`Self::SetupRefused`]). An exit that
    /// predates it decodes nothing and, in strict mode, answers the plain
    /// `Rejected`: that answer tells the client to send this exit the legacy
    /// request.
    IpRequestDated {
        /// As [`Self::IpRequest::prefer_ipv4`].
        prefer_ipv4: Option<[u8; 4]>,
        /// As [`Self::IpRequest::client_pubkey`].
        client_pubkey: Option<[u8; 32]>,
        /// As [`Self::IpRequest::wants_ipv6`].
        wants_ipv6: bool,
        /// The `/v3` proof of possession, over the time as well.
        pop_sig: Option<PopSignature>,
        /// As [`Self::IpRequest::wants_daita`].
        wants_daita: bool,
        /// The client's wall clock, Unix seconds.
        client_unix_secs: u64,
    },

    /// Client -> exit, setup stream (discriminant 18). A dated
    /// [`Self::IpRequestV7Detailed`]: the same fields in the same order, then
    /// the client's wall clock. A refused token is answered with
    /// [`Self::TokenRejected`], as for the detailed request. Freshness and
    /// binding as for [`Self::IpRequestDated`].
    IpRequestV7Dated {
        /// As [`Self::IpRequestV7::prefer_ipv4`].
        prefer_ipv4: Option<[u8; 4]>,
        /// As [`Self::IpRequestV7::wants_ipv6`].
        wants_ipv6: bool,
        /// As [`Self::IpRequestV7::session_tokens`].
        session_tokens: Vec<SessionToken>,
        /// As [`Self::IpRequestV7::wants_daita`].
        wants_daita: bool,
        /// The client's wall clock, Unix seconds.
        client_unix_secs: u64,
    },

    /// Client -> exit, setup stream (discriminant 19). A dated
    /// [`Self::IpRequestRoute`]: the same fields in the same order, then the
    /// client's wall clock. Freshness and binding as for
    /// [`Self::IpRequestDated`].
    IpRequestRouteDated {
        /// As [`Self::IpRequestRoute::prefer_ipv4`].
        prefer_ipv4: Option<[u8; 4]>,
        /// As [`Self::IpRequestRoute::wants_ipv6`].
        wants_ipv6: bool,
        /// As [`Self::IpRequestRoute::route_locator`].
        route_locator: crate::route_admission::SealedToApi,
        /// As [`Self::IpRequestRoute::wants_daita`].
        wants_daita: bool,
        /// The client's wall clock, Unix seconds.
        client_unix_secs: u64,
    },

    /// Exit -> client, setup stream (discriminant 20). The refusal of a dated
    /// request where a legacy request would get the plain [`Self::Rejected`]:
    /// not authorized, too far from the exit's clock, or a setup key the exit
    /// already saw. Sealed before the same single opaque close as every policy
    /// refusal. `reason_code` is a [`crate::SetupRefusalCode`] as a plain `u8`
    /// so an unknown code still decodes.
    SetupRefused {
        /// See [`crate::SetupRefusalCode`].
        reason_code: u8,
    },

    /// Client -> exit, **uplink datagram** (discriminant 21), sealed under
    /// the PREVIOUS epoch's session. Announces the key of the client's next
    /// epoch on this connection. On a connection set up with a dated request
    /// the exit drops every frame whose key it was not given this way or by
    /// the setup, before building any session from it: on a relayed circuit
    /// the exit's peer is the relay, which can create a session against the
    /// exit's public key as easily as the client can, but cannot seal under
    /// the client's. The AEAD tag under the previous session is the
    /// authenticator. An exit that predates it drops it as an unknown control
    /// frame.
    SessionRekey {
        /// The `encapsulated_key` every frame of the new epoch carries.
        new_encapsulated_key: [u8; 32],
        /// The new epoch, one above the epoch of the frame carrying this.
        new_epoch: u32,
    },

    /// Client -> exit, setup stream (discriminant 22). An
    /// [`Self::IpRequestRouteDated`] whose locator is sealed under route
    /// admission `v2` ([`crate::route_admission::SealedToApiV2`]), the same
    /// fields in the same order. An exit that predates it decodes nothing
    /// and answers the plain [`Self::Rejected`], which a client reads as an
    /// exit without route admission.
    IpRequestRouteV2Dated {
        /// As [`Self::IpRequestRoute::prefer_ipv4`].
        prefer_ipv4: Option<[u8; 4]>,
        /// As [`Self::IpRequestRoute::wants_ipv6`].
        wants_ipv6: bool,
        /// The anchor secret sealed under `v2` for this exit.
        route_locator: crate::route_admission::SealedToApiV2,
        /// As [`Self::IpRequestRoute::wants_daita`].
        wants_daita: bool,
        /// The client's wall clock, Unix seconds.
        client_unix_secs: u64,
    },

    /// Client -> exit, **uplink datagram** on a main session (discriminant
    /// 23). One part of a [`RouteAnchorRequestV2`]: a `v2` anchor
    /// registration carries a post-quantum ciphertext, which with a token
    /// does not fit one datagram on the smallest path the engine serves, so
    /// it travels in [`ROUTE_ANCHOR_PART_LEN`]-byte parts the exit puts back
    /// together ([`RouteAnchorParts`]). Answered, like
    /// [`Self::RouteAnchorRequest`], by [`Self::RouteAnchorAck`]; a deployed
    /// exit drops every uplink control datagram, so an old exit never
    /// answers.
    RouteAnchorRequestPart {
        /// Names one registration: a part of another id starts over.
        request_id: u16,
        /// This part's place, from `0`.
        index: u8,
        /// How many parts the registration has.
        count: u8,
        /// The part's bytes of the encoded [`RouteAnchorRequestV2`].
        bytes: Vec<u8>,
    },
}

/// Largest part of a [`RouteAnchorRequestV2`] in one
/// [`WarrenControlMessage::RouteAnchorRequestPart`]: with the control
/// header and a `/v2` data frame around it, a part stays far below the
/// datagram a path at the engine's minimum tunnel MTU carries.
pub const ROUTE_ANCHOR_PART_LEN: usize = 600;

/// Most parts one registration may have, which bounds what an exit holds
/// per connection while it waits for the rest.
pub const ROUTE_ANCHOR_MAX_PARTS: u8 = 4;

/// A route admission `v2` anchor registration: the anchor secret sealed to
/// the control plane with the serial of the token the main session holds,
/// and a fresh token after a `needs token` ack, as in
/// [`WarrenControlMessage::RouteAnchorRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAnchorRequestV2 {
    /// The anchor secret sealed under `v2`.
    pub sealed_anchor: crate::route_admission::SealedToApiV2,
    /// A fresh session token, only after a `needs token` ack.
    pub session_token: Option<SessionToken>,
}

impl RouteAnchorRequestV2 {
    /// The registration as the datagrams that carry it, under `request_id`.
    ///
    /// # Errors
    ///
    /// [`ControlError::Decode`] if postcard fails to encode it, and
    /// [`ControlError::TooManyParts`] past [`ROUTE_ANCHOR_MAX_PARTS`].
    pub fn to_parts(&self, request_id: u16) -> Result<Vec<WarrenControlMessage>, ControlError> {
        let body = postcard::to_stdvec(self).map_err(ControlError::Decode)?;
        let chunks: Vec<&[u8]> = body.chunks(ROUTE_ANCHOR_PART_LEN).collect();
        let count = u8::try_from(chunks.len())
            .ok()
            .filter(|count| *count <= ROUTE_ANCHOR_MAX_PARTS)
            .ok_or(ControlError::TooManyParts)?;
        Ok(chunks
            .into_iter()
            .zip(0u8..)
            .map(
                |(bytes, index)| WarrenControlMessage::RouteAnchorRequestPart {
                    request_id,
                    index,
                    count,
                    bytes: bytes.to_vec(),
                },
            )
            .collect())
    }
}

/// The parts of one [`RouteAnchorRequestV2`] an exit has received on a
/// connection. A part of another request id, or one that disagrees on the
/// count, starts over: a client sends one registration at a time and
/// resends every part until it is answered, so a lost part costs one
/// resend.
#[derive(Debug, Default)]
pub struct RouteAnchorParts {
    request_id: u16,
    count: u8,
    parts: Vec<Option<Vec<u8>>>,
}

impl RouteAnchorParts {
    /// Take one part; the registration once every part is in. A part that
    /// cannot belong to any registration (no parts, too many, an index past
    /// the count, an oversized part) is dropped and changes nothing.
    pub fn accept(
        &mut self,
        request_id: u16,
        index: u8,
        count: u8,
        bytes: &[u8],
    ) -> Option<RouteAnchorRequestV2> {
        if count == 0
            || count > ROUTE_ANCHOR_MAX_PARTS
            || index >= count
            || bytes.len() > ROUTE_ANCHOR_PART_LEN
        {
            return None;
        }
        if self.parts.is_empty() || self.request_id != request_id || self.count != count {
            self.request_id = request_id;
            self.count = count;
            self.parts = vec![None; usize::from(count)];
        }
        self.parts[usize::from(index)] = Some(bytes.to_vec());
        if self.parts.iter().any(Option::is_none) {
            return None;
        }
        let body: Vec<u8> = self.parts.drain(..).flatten().flatten().collect();
        postcard::from_bytes(&body).ok()
    }
}

impl WarrenControlMessage {
    /// The variant name, and never the body: a request carries a client
    /// pubkey, tokens or a sealed blob, so logs name the variant only.
    #[must_use]
    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::IpRequest { .. } => "IpRequest",
            Self::IpAssign { .. } => "IpAssign",
            Self::IpExhausted => "IpExhausted",
            Self::Rejected => "Rejected",
            Self::ExitDraining { .. } => "ExitDraining",
            Self::IpRequestV7 { .. } => "IpRequestV7",
            Self::RejectedBanned { .. } => "RejectedBanned",
            Self::IpRequestRoute { .. } => "IpRequestRoute",
            Self::RouteRejected { .. } => "RouteRejected",
            Self::RouteAnchorRequest { .. } => "RouteAnchorRequest",
            Self::RouteAnchorAck { .. } => "RouteAnchorAck",
            Self::RouteEnded { .. } => "RouteEnded",
            Self::RejectedDeviceLimit => "RejectedDeviceLimit",
            Self::LeaseRefresh { .. } => "LeaseRefresh",
            Self::LeaseRefreshAck { .. } => "LeaseRefreshAck",
            Self::IpRequestV7Detailed { .. } => "IpRequestV7Detailed",
            Self::TokenRejected { .. } => "TokenRejected",
            Self::IpRequestDated { .. } => "IpRequestDated",
            Self::IpRequestV7Dated { .. } => "IpRequestV7Dated",
            Self::IpRequestRouteDated { .. } => "IpRequestRouteDated",
            Self::SetupRefused { .. } => "SetupRefused",
            Self::SessionRekey { .. } => "SessionRekey",
            Self::IpRequestRouteV2Dated { .. } => "IpRequestRouteV2Dated",
            Self::RouteAnchorRequestPart { .. } => "RouteAnchorRequestPart",
        }
    }

    /// The client's wall clock a dated setup request carries, `None` for
    /// every other message (the legacy requests included).
    #[must_use]
    pub fn setup_unix_secs(&self) -> Option<u64> {
        match self {
            Self::IpRequestDated {
                client_unix_secs, ..
            }
            | Self::IpRequestV7Dated {
                client_unix_secs, ..
            }
            | Self::IpRequestRouteDated {
                client_unix_secs, ..
            }
            | Self::IpRequestRouteV2Dated {
                client_unix_secs, ..
            } => Some(*client_unix_secs),
            _ => None,
        }
    }
}

/// Encode a control message into the wire layout (marker + version +
/// postcard payload). The returned `Vec<u8>` is suitable for sealing
/// inside a [`crate::WarrenMultihopFrame`] as the plaintext.
///
/// # Errors
///
/// Propagates [`ControlError::Decode`] only if postcard fails to encode
/// the message (out-of-memory in practice; bounded fields rule out the
/// usual overflow paths).
pub fn encode_control(msg: &WarrenControlMessage) -> Result<Vec<u8>, ControlError> {
    let payload = postcard::to_stdvec(msg).map_err(ControlError::Decode)?;
    let mut out = Vec::with_capacity(2 + payload.len());
    out.push(CONTROL_FIRST_BYTE);
    out.push(CONTROL_VERSION_V3);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Try to decode a plaintext as a control message.
///
/// - `Ok(Some(msg))` - the plaintext starts with [`CONTROL_FIRST_BYTE`]
///   and parses cleanly. Caller should consume it as a control message
///   and NOT forward it to the TUN.
/// - `Ok(None)` - the plaintext does **not** start with the control
///   marker. Caller should fall through to the normal IP-packet
///   dispatch (or the DAITA dummy filter).
/// - `Err(_)` - the plaintext starts with the marker but is malformed
///   (truncation, version mismatch, trailing bytes, or postcard decode
///   failure). Caller SHOULD drop the frame and MAY log a warning.
///
/// # Errors
///
/// See [`ControlError`].
pub fn try_decode_control(plaintext: &[u8]) -> Result<Option<WarrenControlMessage>, ControlError> {
    let Some(&first) = plaintext.first() else {
        return Ok(None);
    };
    if first != CONTROL_FIRST_BYTE {
        return Ok(None);
    }
    if plaintext.len() < 2 {
        return Err(ControlError::TooShort {
            got: plaintext.len(),
        });
    }
    let version = plaintext[1];
    if version != CONTROL_VERSION_V3 {
        return Err(ControlError::UnsupportedVersion {
            got: version,
            expected: CONTROL_VERSION_V3,
        });
    }
    // `take_from_bytes` + explicit rest check rejects trailing bytes after
    // a valid message (anti-ambiguity): one plaintext is exactly one
    // control message.
    let (msg, rest): (WarrenControlMessage, &[u8]) = postcard::take_from_bytes(&plaintext[2..])?;
    if !rest.is_empty() {
        return Err(ControlError::TrailingBytes);
    }
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-impl golden shared with the TS client (`edge.control.test.ts`).
    /// Changing these bytes is a wire break across the sibling SDKs.
    #[test]
    fn ip_assign_v4_only_golden_matches_ts_vector() {
        let msg = WarrenControlMessage::IpAssign {
            ipv4: [10, 66, 0, 3],
            prefix_len: 24,
            gateway_ipv4: [10, 66, 0, 1],
            ipv6: None,
            prefix_len_v6: 0,
            gateway_ipv6: None,
            daita_spec: None,
        };
        let encoded = encode_control(&msg).expect("encode");
        assert_eq!(hex::encode(&encoded), "c003010a420003180a42000100000000");
        // And it round-trips back to the same message.
        assert_eq!(try_decode_control(&encoded).expect("decode"), Some(msg));
    }

    #[test]
    fn round_trip_ip_request_v4_only() {
        let msg = WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let encoded = encode_control(&msg).expect("encode");
        assert_eq!(encoded[0], CONTROL_FIRST_BYTE);
        assert_eq!(encoded[1], CONTROL_VERSION_V3);
        let decoded = try_decode_control(&encoded)
            .expect("decode result")
            .expect("control message present");
        assert_eq!(decoded, msg);
    }

    #[test]
    fn round_trip_ip_request_with_pubkey_pop_and_wants_ipv6() {
        for wants_ipv6 in [true, false] {
            let msg = WarrenControlMessage::IpRequest {
                prefer_ipv4: Some([10, 66, 0, 42]),
                client_pubkey: Some([0x42; 32]),
                wants_ipv6,
                pop_sig: Some(PopSignature([0xA5; 64])),
                wants_daita: false,
            };
            let decoded = try_decode_control(&encode_control(&msg).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(
                decoded, msg,
                "IpRequest must round-trip (wants_ipv6={wants_ipv6})"
            );
        }
    }

    #[test]
    fn round_trip_ip_request_v7_with_tokens() {
        for wants_ipv6 in [true, false] {
            let msg = WarrenControlMessage::IpRequestV7 {
                prefer_ipv4: Some([10, 66, 0, 7]),
                wants_ipv6,
                session_tokens: vec![
                    SessionToken([0xAB; warrenguard_wire::SESSION_TOKEN_LEN]),
                    SessionToken([0xCD; warrenguard_wire::SESSION_TOKEN_LEN]),
                ],
                wants_daita: false,
            };
            let decoded = try_decode_control(&encode_control(&msg).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(
                decoded, msg,
                "IpRequestV7 must round-trip (wants_ipv6={wants_ipv6})"
            );
        }
    }

    #[test]
    fn ip_request_v7_wire_layout_is_frozen() {
        // Golden vector: pin the exact bytes so a drift is caught. The v7
        // variant is APPENDED, so it must not disturb the existing layout:
        // the v6 IpRequest keeps enum discriminant 0 (checked below).
        let len = warrenguard_wire::SESSION_TOKEN_LEN;
        let msg = WarrenControlMessage::IpRequestV7 {
            prefer_ipv4: None,
            wants_ipv6: false,
            session_tokens: vec![SessionToken(vec![0xCD; len].try_into().unwrap())],
            wants_daita: false,
        };
        let bytes = encode_control(&msg).unwrap();
        let mut expected = vec![
            CONTROL_FIRST_BYTE, // 0xC0 marker
            CONTROL_VERSION_V3, // 0x03 version
            0x05,               // enum discriminant: 6th variant (IpRequestV7)
            0x00,               // prefer_ipv4: Option None
            0x00,               // wants_ipv6: false
            0x01,               // session_tokens: Vec length = 1
        ];
        expected.extend_from_slice(&vec![0xCD; len]); // token[0] raw bytes
        expected.push(0x00); // wants_daita: false
        assert_eq!(bytes, expected, "v7 IpRequest control layout is frozen");

        // The pre-existing v6 IpRequest MUST still encode at discriminant 0
        // (proves appending the variant did not renumber the others).
        let v6 = WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let v6_bytes = encode_control(&v6).unwrap();
        assert_eq!(
            v6_bytes[2], 0x00,
            "v6 IpRequest must keep enum discriminant 0"
        );
    }

    #[test]
    fn round_trip_ip_assign_v4_only_and_dual_stack() {
        // v4-only: the exit did not grant v6 (ipv6 None = the capability echo).
        let v4_only = WarrenControlMessage::IpAssign {
            ipv4: [10, 66, 0, 8],
            prefix_len: 24,
            gateway_ipv4: [10, 66, 0, 1],
            ipv6: None,
            prefix_len_v6: 0,
            gateway_ipv6: None,
            daita_spec: None,
        };
        let decoded = try_decode_control(&encode_control(&v4_only).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(decoded, v4_only, "v4-only IpAssign must round-trip");

        // dual-stack: v6 granted.
        let dual = WarrenControlMessage::IpAssign {
            ipv4: [10, 66, 0, 7],
            prefix_len: 24,
            gateway_ipv4: [10, 66, 0, 1],
            ipv6: Some([
                0xfd, 0xcc, 0, 0x0f, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
            ]),
            prefix_len_v6: 64,
            gateway_ipv6: Some([
                0xfd, 0xcc, 0, 0x0f, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            ]),
            daita_spec: None,
        };
        let decoded = try_decode_control(&encode_control(&dual).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(decoded, dual, "dual-stack IpAssign must round-trip");
    }

    #[test]
    fn round_trip_ip_exhausted_and_rejected() {
        for msg in [
            WarrenControlMessage::IpExhausted,
            WarrenControlMessage::Rejected,
            WarrenControlMessage::RejectedBanned { reason_code: 0 },
            // A distinct, non-zero reason code must survive the round-trip:
            // the exit's product-defined category reaches the client intact.
            WarrenControlMessage::RejectedBanned { reason_code: 1 },
        ] {
            let decoded = try_decode_control(&encode_control(&msg).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(decoded, msg);
        }
    }

    // ---- Frozen wire vectors (/v2) ----
    //
    // Every expected byte is a hard literal on purpose: a vector that
    // re-derives its expectation from the constants under test would
    // pass through any drift. Any failure here means the wire layout
    // moved - bump CONTROL_VERSION and freeze new vectors.

    #[test]
    fn ip_request_minimal_wire_layout_is_frozen() {
        let msg = WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        };
        let encoded = encode_control(&msg).unwrap();
        assert_eq!(
            encoded,
            vec![
                0xC0, // CONTROL_FIRST_BYTE
                0x03, // CONTROL_VERSION_V3
                0x00, // variant tag 0 (IpRequest)
                0x00, // prefer_ipv4 = None
                0x00, // client_pubkey = None
                0x00, // wants_ipv6 = false
                0x00, // pop_sig = None
                0x00, // wants_daita = false
            ],
            "minimal IpRequest wire layout drifted - bump the version byte + freeze a new vector"
        );
    }

    #[test]
    fn ip_request_full_wire_layout_is_frozen() {
        let msg = WarrenControlMessage::IpRequest {
            prefer_ipv4: Some([10, 66, 0, 42]),
            client_pubkey: Some([0x42; 32]),
            wants_ipv6: true,
            pop_sig: Some(PopSignature([0xA5; 64])),
            wants_daita: true,
        };
        let encoded = encode_control(&msg).unwrap();
        let mut expected = vec![
            0xC0, // CONTROL_FIRST_BYTE
            0x03, // CONTROL_VERSION_V3
            0x00, // variant tag 0 (IpRequest)
            0x01, // prefer_ipv4 = Some
            10, 66, 0, 42,   // prefer_ipv4 bytes
            0x01, // client_pubkey = Some
        ];
        expected.extend_from_slice(&[0x42; 32]); // client_pubkey bytes
        expected.push(0x01); // wants_ipv6 = true
        expected.push(0x01); // pop_sig = Some
        expected.extend_from_slice(&[0xA5; 64]); // raw signature, no length prefix
        expected.push(0x01); // wants_daita = true
        assert_eq!(
            encoded, expected,
            "full IpRequest wire layout drifted - bump the version byte + freeze a new vector"
        );
    }

    #[test]
    fn ip_assign_wire_layout_is_frozen() {
        let msg = WarrenControlMessage::IpAssign {
            ipv4: [10, 66, 0, 7],
            prefix_len: 24,
            gateway_ipv4: [10, 66, 0, 1],
            ipv6: None,
            prefix_len_v6: 0,
            gateway_ipv6: None,
            daita_spec: None,
        };
        let encoded = encode_control(&msg).unwrap();
        assert_eq!(
            encoded,
            vec![
                0xC0, // CONTROL_FIRST_BYTE
                0x03, // CONTROL_VERSION_V3
                0x01, // variant tag 1 (IpAssign)
                10, 66, 0, 7,  // ipv4
                24, // prefix_len
                10, 66, 0, 1,    // gateway_ipv4
                0x00, // ipv6 = None
                0x00, // prefix_len_v6
                0x00, // gateway_ipv6 = None
                0x00, // daita_spec = None (the exit did not grant the defense)
            ],
            "IpAssign wire layout drifted - bump the version byte + freeze a new vector"
        );
    }

    #[test]
    fn ip_exhausted_wire_layout_is_frozen() {
        let encoded = encode_control(&WarrenControlMessage::IpExhausted).unwrap();
        assert_eq!(
            encoded,
            vec![0xC0, 0x03, 0x02],
            "IpExhausted wire layout drifted - bump the version byte + freeze a new vector"
        );
    }

    #[test]
    fn rejected_wire_layout_is_frozen() {
        let encoded = encode_control(&WarrenControlMessage::Rejected).unwrap();
        assert_eq!(
            encoded,
            vec![0xC0, 0x03, 0x03],
            "Rejected wire layout drifted - bump the version byte + freeze a new vector"
        );
    }

    #[test]
    fn rejected_banned_wire_layout_is_frozen() {
        // Appended variant: discriminant 6, then a single u8 reason code.
        // Freezing the bytes proves the ban rejection did not disturb any
        // earlier variant's layout and that the reason code trails the
        // discriminant. A drift here means the wire moved - bump
        // CONTROL_VERSION and freeze a new vector.
        let unspecified =
            encode_control(&WarrenControlMessage::RejectedBanned { reason_code: 0 }).unwrap();
        assert_eq!(
            unspecified,
            vec![0xC0, 0x03, 0x06, 0x00],
            "RejectedBanned(0) wire layout drifted - bump the version byte + freeze a new vector"
        );
        // A non-zero product code trails the discriminant as one raw byte.
        let coded =
            encode_control(&WarrenControlMessage::RejectedBanned { reason_code: 1 }).unwrap();
        assert_eq!(
            coded,
            vec![0xC0, 0x03, 0x06, 0x01],
            "RejectedBanned reason code must be the 4th byte"
        );
        // The pre-existing Rejected MUST still encode at discriminant 3
        // (proves appending the ban variant did not renumber the others).
        assert_eq!(
            encode_control(&WarrenControlMessage::Rejected).unwrap()[2],
            0x03,
            "Rejected must keep enum discriminant 3 after appending RejectedBanned"
        );
    }

    #[test]
    fn exit_draining_wire_layout_is_frozen() {
        // ADR 36: variant tag 0x04, then postcard(u64 deadline as varint)
        // + u8 reason. deadline 1_700_000_120, reason 0. The bytes are a
        // hard literal captured from the encoder; a drift here means the
        // wire moved - bump CONTROL_VERSION and freeze a new vector.
        let encoded = encode_control(&WarrenControlMessage::ExitDraining {
            deadline_unix_secs: 1_700_000_120,
            reason_code: 0,
        })
        .unwrap();
        assert_eq!(
            encoded,
            vec![0xC0, 0x03, 0x04, 0xF8, 0xE2, 0xCF, 0xAA, 0x06, 0x00],
            "ExitDraining wire layout drifted - bump the version byte + freeze a new vector"
        );
    }

    #[test]
    fn exit_draining_round_trips() {
        // Behavioural: a mid-session drain advisory survives encode/decode
        // with both fields intact.
        let msg = WarrenControlMessage::ExitDraining {
            deadline_unix_secs: 1_700_000_120,
            reason_code: 7,
        };
        let encoded = encode_control(&msg).unwrap();
        let decoded = try_decode_control(&encoded)
            .expect("decode result")
            .expect("control message present");
        assert_eq!(decoded, msg, "ExitDraining must round-trip exactly");
    }

    // ---- Route admission (appended variants 7 to 11) ----

    use crate::route_admission::{SEALED_TO_API_LEN, SealedToApi};

    fn blob(fill: u8) -> SealedToApi {
        SealedToApi::from_bytes(&[fill; SEALED_TO_API_LEN])
    }

    #[test]
    fn ip_request_route_wire_layout_is_frozen() {
        let minimal = encode_control(&WarrenControlMessage::IpRequestRoute {
            prefer_ipv4: None,
            wants_ipv6: false,
            route_locator: blob(0x42),
            wants_daita: false,
        })
        .unwrap();
        let mut expected = vec![
            0xC0, 0x03, 0x07, // marker, version, variant tag 7
            0x00, // prefer_ipv4 = None
            0x00, // wants_ipv6 = false
        ];
        expected.extend_from_slice(&[0x42; 81]); // locator raw, no length prefix
        expected.push(0x00); // wants_daita = false
        assert_eq!(minimal, expected, "IpRequestRoute wire layout drifted");
        assert_eq!(minimal.len(), 87);

        let full = encode_control(&WarrenControlMessage::IpRequestRoute {
            prefer_ipv4: Some([10, 66, 0, 42]),
            wants_ipv6: true,
            route_locator: blob(0x42),
            wants_daita: true,
        })
        .unwrap();
        let mut expected = vec![0xC0, 0x03, 0x07, 0x01, 10, 66, 0, 42, 0x01];
        expected.extend_from_slice(&[0x42; 81]);
        expected.push(0x01);
        assert_eq!(full, expected, "IpRequestRoute with options drifted");
    }

    #[test]
    fn route_rejected_and_route_ended_wire_layouts_are_frozen() {
        assert_eq!(
            encode_control(&WarrenControlMessage::RouteRejected { reason_code: 2 }).unwrap(),
            vec![0xC0, 0x03, 0x08, 0x02],
            "RouteRejected is tag 8 then one reason byte"
        );
        assert_eq!(
            encode_control(&WarrenControlMessage::RouteEnded { reason_code: 1 }).unwrap(),
            vec![0xC0, 0x03, 0x0B, 0x01],
            "RouteEnded is tag 11 then one reason byte"
        );
    }

    #[test]
    fn route_anchor_request_wire_layout_is_frozen() {
        let bare = encode_control(&WarrenControlMessage::RouteAnchorRequest {
            sealed_anchor: blob(0x5A),
            session_token: None,
        })
        .unwrap();
        let mut expected = vec![0xC0, 0x03, 0x09];
        expected.extend_from_slice(&[0x5A; 81]);
        expected.push(0x00); // session_token = None
        assert_eq!(bare, expected, "RouteAnchorRequest wire layout drifted");
        assert_eq!(
            bare.len(),
            85,
            "doc 107 section 7.3: 85 bytes without a token"
        );

        let len = warrenguard_wire::SESSION_TOKEN_LEN;
        let with_token = encode_control(&WarrenControlMessage::RouteAnchorRequest {
            sealed_anchor: blob(0x5A),
            session_token: Some(Box::new(SessionToken(
                [0xCD; warrenguard_wire::SESSION_TOKEN_LEN],
            ))),
        })
        .unwrap();
        let mut expected = vec![0xC0, 0x03, 0x09];
        expected.extend_from_slice(&[0x5A; 81]);
        expected.push(0x01);
        expected.extend_from_slice(&vec![0xCD; len]); // raw token, no length prefix
        assert_eq!(with_token, expected);
        assert_eq!(
            with_token.len(),
            439,
            "doc 107 section 7.3: 439 bytes with a token"
        );
    }

    #[test]
    fn route_anchor_ack_wire_layout_is_frozen() {
        assert_eq!(
            encode_control(&WarrenControlMessage::RouteAnchorAck {
                status: 0,
                max_routes: 32
            })
            .unwrap(),
            vec![0xC0, 0x03, 0x0A, 0x00, 0x20],
            "RouteAnchorAck is tag 10, one status byte, max_routes as a varint"
        );
        assert_eq!(
            encode_control(&WarrenControlMessage::RouteAnchorAck {
                status: 5,
                max_routes: 256
            })
            .unwrap(),
            vec![0xC0, 0x03, 0x0A, 0x05, 0x80, 0x02],
            "a two-byte varint for max_routes past 127"
        );
    }

    #[test]
    fn lease_refresh_wire_layout_is_frozen() {
        assert_eq!(
            encode_control(&WarrenControlMessage::LeaseRefresh {
                session_token: None
            })
            .unwrap(),
            vec![0xC0, 0x03, 0x0D, 0x00],
            "LeaseRefresh is tag 13, then None: the capability announcement"
        );
        let len = warrenguard_wire::SESSION_TOKEN_LEN;
        let with_token = encode_control(&WarrenControlMessage::LeaseRefresh {
            session_token: Some(Box::new(SessionToken(
                [0xCD; warrenguard_wire::SESSION_TOKEN_LEN],
            ))),
        })
        .unwrap();
        let mut expected = vec![0xC0, 0x03, 0x0D, 0x01];
        expected.extend_from_slice(&vec![0xCD; len]); // raw token, no length prefix
        assert_eq!(with_token, expected, "LeaseRefresh wire layout drifted");
        assert_eq!(with_token.len(), 358);
    }

    #[test]
    fn lease_refresh_ack_wire_layout_is_frozen() {
        assert_eq!(
            encode_control(&WarrenControlMessage::LeaseRefreshAck { status: 5 }).unwrap(),
            vec![0xC0, 0x03, 0x0E, 0x05],
            "LeaseRefreshAck is tag 14 then one status byte"
        );
    }

    #[test]
    fn ip_request_v7_detailed_carries_the_fields_of_ip_request_v7_under_tag_15() {
        let tokens = vec![SessionToken([0xCD; warrenguard_wire::SESSION_TOKEN_LEN])];
        let plain = encode_control(&WarrenControlMessage::IpRequestV7 {
            prefer_ipv4: Some([10, 66, 0, 9]),
            wants_ipv6: true,
            session_tokens: tokens.clone(),
            wants_daita: true,
        })
        .unwrap();
        let detailed = encode_control(&WarrenControlMessage::IpRequestV7Detailed {
            prefer_ipv4: Some([10, 66, 0, 9]),
            wants_ipv6: true,
            session_tokens: tokens,
            wants_daita: true,
        })
        .unwrap();
        assert_eq!(detailed[2], 0x0F, "IpRequestV7Detailed is tag 15");
        assert_eq!(
            detailed[3..],
            plain[3..],
            "the fields follow the tag exactly as in IpRequestV7"
        );
    }

    #[test]
    fn token_rejected_wire_layout_is_frozen() {
        assert_eq!(
            encode_control(&WarrenControlMessage::TokenRejected { reason_code: 1 }).unwrap(),
            vec![0xC0, 0x03, 0x10, 0x01],
            "TokenRejected is tag 16 then one reason byte"
        );
    }

    /// A dated request is its legacy request's fields under a new tag, then
    /// the time as a postcard varint.
    fn assert_dated_layout(
        legacy: &WarrenControlMessage,
        dated: &WarrenControlMessage,
        tag: u8,
        unix_secs: u64,
    ) {
        let legacy = encode_control(legacy).unwrap();
        let dated_bytes = encode_control(dated).unwrap();
        assert_eq!(dated_bytes[2], tag, "{} tag", dated.variant_name());
        let time = postcard::to_stdvec(&unix_secs).unwrap();
        let fields_end = dated_bytes.len() - time.len();
        assert_eq!(
            dated_bytes[3..fields_end],
            legacy[3..],
            "{}: the legacy fields follow the tag in the same order",
            dated.variant_name()
        );
        assert_eq!(dated_bytes[fields_end..], time[..], "then the time");
        assert_eq!(dated.setup_unix_secs(), Some(unix_secs));
        assert_eq!(
            try_decode_control(&dated_bytes).unwrap().as_ref(),
            Some(dated),
            "{} round-trips",
            dated.variant_name()
        );
    }

    #[test]
    fn ip_request_dated_is_the_wallet_request_then_the_time_under_tag_17() {
        let t = 1_800_000_000;
        assert_dated_layout(
            &WarrenControlMessage::IpRequest {
                prefer_ipv4: Some([10, 66, 0, 42]),
                client_pubkey: Some([0x42; 32]),
                wants_ipv6: true,
                pop_sig: Some(PopSignature([0xA5; 64])),
                wants_daita: true,
            },
            &WarrenControlMessage::IpRequestDated {
                prefer_ipv4: Some([10, 66, 0, 42]),
                client_pubkey: Some([0x42; 32]),
                wants_ipv6: true,
                pop_sig: Some(PopSignature([0xA5; 64])),
                wants_daita: true,
                client_unix_secs: t,
            },
            0x11,
            t,
        );
    }

    #[test]
    fn ip_request_v7_dated_is_the_detailed_request_then_the_time_under_tag_18() {
        let t = 1_800_000_001;
        let tokens = vec![SessionToken([0xCD; warrenguard_wire::SESSION_TOKEN_LEN])];
        assert_dated_layout(
            &WarrenControlMessage::IpRequestV7Detailed {
                prefer_ipv4: Some([0, 0, 0, 0]),
                wants_ipv6: false,
                session_tokens: tokens.clone(),
                wants_daita: true,
            },
            &WarrenControlMessage::IpRequestV7Dated {
                prefer_ipv4: Some([0, 0, 0, 0]),
                wants_ipv6: false,
                session_tokens: tokens,
                wants_daita: true,
                client_unix_secs: t,
            },
            0x12,
            t,
        );
    }

    #[test]
    fn ip_request_route_dated_is_the_route_request_then_the_time_under_tag_19() {
        let t = 1_800_000_002;
        assert_dated_layout(
            &WarrenControlMessage::IpRequestRoute {
                prefer_ipv4: None,
                wants_ipv6: true,
                route_locator: blob(0x3C),
                wants_daita: false,
            },
            &WarrenControlMessage::IpRequestRouteDated {
                prefer_ipv4: None,
                wants_ipv6: true,
                route_locator: blob(0x3C),
                wants_daita: false,
                client_unix_secs: t,
            },
            0x13,
            t,
        );
    }

    #[test]
    fn setup_refused_wire_layout_is_frozen() {
        assert_eq!(
            encode_control(&WarrenControlMessage::SetupRefused { reason_code: 2 }).unwrap(),
            vec![0xC0, 0x03, 0x14, 0x02],
            "SetupRefused is tag 20 then one reason byte"
        );
    }

    #[test]
    fn session_rekey_wire_layout_is_frozen() {
        let bytes = encode_control(&WarrenControlMessage::SessionRekey {
            new_encapsulated_key: [0x6E; 32],
            new_epoch: 300,
        })
        .unwrap();
        let mut expected = vec![0xC0, 0x03, 0x15];
        expected.extend_from_slice(&[0x6E; 32]);
        expected.extend_from_slice(&[0xAC, 0x02]);
        assert_eq!(
            bytes, expected,
            "SessionRekey is tag 21, the raw 32-byte key, then the epoch as a varint"
        );
    }

    // ---- Route admission v2 (appended variants 22 and 23) ----

    use crate::route_admission::{ROUTE_ADMISSION_V2_SUITE, SealedToApiV2, sealed_to_api_v2_len};

    fn blob_v2(fill: u8) -> SealedToApiV2 {
        let mut bytes = vec![fill; sealed_to_api_v2_len(ROUTE_ADMISSION_V2_SUITE)];
        bytes[..2].copy_from_slice(&u16::from(ROUTE_ADMISSION_V2_SUITE).to_be_bytes());
        SealedToApiV2::from_slice(&bytes).expect("a v2 blob")
    }

    #[test]
    fn ip_request_route_v2_dated_is_the_dated_route_request_with_a_v2_locator_under_tag_22() {
        let t = 1_800_000_003;
        let locator = blob_v2(0x3D);
        let bytes = encode_control(&WarrenControlMessage::IpRequestRouteV2Dated {
            prefer_ipv4: None,
            wants_ipv6: true,
            route_locator: locator.clone(),
            wants_daita: false,
            client_unix_secs: t,
        })
        .unwrap();
        let mut expected = vec![0xC0, 0x03, 0x16, 0x00, 0x01];
        let len = locator.as_bytes().len();
        expected.extend_from_slice(&[0x80 | (len & 0x7F) as u8, (len >> 7) as u8]);
        expected.extend_from_slice(locator.as_bytes());
        expected.push(0x00);
        expected.extend_from_slice(&postcard::to_stdvec(&t).unwrap());
        assert_eq!(
            bytes, expected,
            "tag 22, then the route request with the v2 locator length-prefixed, then the time"
        );
        let decoded = try_decode_control(&bytes).unwrap().unwrap();
        assert_eq!(decoded.setup_unix_secs(), Some(t));
    }

    #[test]
    fn a_v2_route_request_carrying_a_v1_locator_does_not_decode() {
        let mut bytes = vec![0xC0, 0x03, 0x16, 0x00, 0x00, SEALED_TO_API_LEN as u8];
        bytes.extend_from_slice(&[0x42; SEALED_TO_API_LEN]);
        bytes.extend_from_slice(&[0x00, 0x00]);
        assert!(try_decode_control(&bytes).is_err());
    }

    fn anchor_v2(with_token: bool) -> RouteAnchorRequestV2 {
        RouteAnchorRequestV2 {
            sealed_anchor: blob_v2(0x5A),
            session_token: with_token
                .then_some(SessionToken([0xCD; warrenguard_wire::SESSION_TOKEN_LEN])),
        }
    }

    #[test]
    fn a_v2_anchor_with_a_token_travels_in_parts_that_each_fit_the_smallest_path() {
        // warrenguard_config::TUNNEL_MIN_MTU, the smallest inner packet a
        // path carries: a part sealed in a data frame stays at or under it.
        const TUNNEL_MIN_MTU: usize = 1200;
        let request = anchor_v2(true);
        let parts = request.to_parts(7).unwrap();
        assert_eq!(
            parts.len(),
            3,
            "1171 + 354 bytes and framing make three parts"
        );
        for part in &parts {
            let datagram = encode_control(part).unwrap();
            assert!(
                datagram.len() + crate::MULTIHOP_FRAME_V2_DATA_MAX_OVERHEAD <= TUNNEL_MIN_MTU,
                "a part datagram of {} bytes must fit the minimum tunnel MTU",
                datagram.len()
            );
        }
        let mut slot = RouteAnchorParts::default();
        let mut done = None;
        for part in parts.iter().rev() {
            let WarrenControlMessage::RouteAnchorRequestPart {
                request_id,
                index,
                count,
                bytes,
            } = part
            else {
                panic!("a part");
            };
            assert!(done.is_none(), "complete only once every part is in");
            done = slot.accept(*request_id, *index, *count, bytes);
        }
        assert_eq!(done, Some(request));
    }

    #[test]
    fn a_part_of_another_registration_starts_the_reassembly_over() {
        let first = anchor_v2(true).to_parts(1).unwrap();
        let second = anchor_v2(false).to_parts(2).unwrap();
        let part = |msg: &WarrenControlMessage| match msg {
            WarrenControlMessage::RouteAnchorRequestPart {
                request_id,
                index,
                count,
                bytes,
            } => (*request_id, *index, *count, bytes.clone()),
            _ => panic!("a part"),
        };
        let mut slot = RouteAnchorParts::default();
        let (id, index, count, bytes) = part(&first[0]);
        assert_eq!(slot.accept(id, index, count, &bytes), None);
        let mut done = None;
        for msg in &second {
            let (id, index, count, bytes) = part(msg);
            done = slot.accept(id, index, count, &bytes);
        }
        assert_eq!(done, Some(anchor_v2(false)), "the newer registration wins");
        let (id, index, count, bytes) = part(&first[1]);
        assert_eq!(
            slot.accept(id, index, count, &bytes),
            None,
            "a late part of the old registration completes nothing"
        );
    }

    #[test]
    fn an_impossible_part_is_dropped() {
        let mut slot = RouteAnchorParts::default();
        assert_eq!(slot.accept(1, 0, 0, &[1]), None, "no parts");
        assert_eq!(slot.accept(1, 2, 2, &[1]), None, "index past the count");
        assert_eq!(
            slot.accept(1, 0, ROUTE_ANCHOR_MAX_PARTS + 1, &[1]),
            None,
            "too many parts"
        );
        assert_eq!(
            slot.accept(1, 0, 1, &[0; ROUTE_ANCHOR_PART_LEN + 1]),
            None,
            "an oversized part"
        );
        assert_eq!(
            slot.accept(1, 0, 1, &[0xFF]),
            None,
            "a complete body that is not a registration"
        );
    }

    #[test]
    fn route_anchor_request_part_wire_layout_is_frozen() {
        let bytes = encode_control(&WarrenControlMessage::RouteAnchorRequestPart {
            request_id: 300,
            index: 1,
            count: 3,
            bytes: vec![0xEE, 0xEF],
        })
        .unwrap();
        assert_eq!(
            bytes,
            vec![0xC0, 0x03, 0x17, 0xAC, 0x02, 0x01, 0x03, 0x02, 0xEE, 0xEF],
            "tag 23, the request id as a varint, index, count, then the bytes"
        );
    }

    #[test]
    fn only_the_dated_requests_carry_a_setup_time() {
        assert_eq!(
            WarrenControlMessage::IpRequest {
                prefer_ipv4: None,
                client_pubkey: None,
                wants_ipv6: false,
                pop_sig: None,
                wants_daita: false,
            }
            .setup_unix_secs(),
            None
        );
        assert_eq!(
            WarrenControlMessage::SessionRekey {
                new_encapsulated_key: [0; 32],
                new_epoch: 1,
            }
            .setup_unix_secs(),
            None
        );
    }

    #[test]
    fn a_deployed_decoder_refuses_the_session_binding_variants() {
        let new_variants = [
            WarrenControlMessage::IpRequestDated {
                prefer_ipv4: None,
                client_pubkey: Some([0x01; 32]),
                wants_ipv6: false,
                pop_sig: Some(PopSignature([0x02; 64])),
                wants_daita: false,
                client_unix_secs: 1_800_000_000,
            },
            WarrenControlMessage::IpRequestV7Dated {
                prefer_ipv4: None,
                wants_ipv6: false,
                session_tokens: vec![SessionToken([0x01; warrenguard_wire::SESSION_TOKEN_LEN])],
                wants_daita: false,
                client_unix_secs: 1_800_000_000,
            },
            WarrenControlMessage::IpRequestRouteDated {
                prefer_ipv4: None,
                wants_ipv6: false,
                route_locator: blob(0x01),
                wants_daita: false,
                client_unix_secs: 1_800_000_000,
            },
            WarrenControlMessage::SetupRefused { reason_code: 1 },
            WarrenControlMessage::SessionRekey {
                new_encapsulated_key: [0x03; 32],
                new_epoch: 1,
            },
        ];
        for msg in new_variants {
            let bytes = encode_control(&msg).unwrap();
            assert!(
                postcard::from_bytes::<DeployedControlMessage>(&bytes[2..]).is_err(),
                "a deployed peer must fail to decode {} (then drop or refuse it), never misread it",
                msg.variant_name()
            );
        }
    }

    #[test]
    fn route_variants_round_trip() {
        for msg in [
            WarrenControlMessage::IpRequestRoute {
                prefer_ipv4: Some([10, 66, 0, 9]),
                wants_ipv6: true,
                route_locator: blob(0x11),
                wants_daita: false,
            },
            WarrenControlMessage::RouteRejected { reason_code: 4 },
            WarrenControlMessage::RouteAnchorRequest {
                sealed_anchor: blob(0x22),
                session_token: Some(Box::new(SessionToken(
                    [0x33; warrenguard_wire::SESSION_TOKEN_LEN],
                ))),
            },
            WarrenControlMessage::RouteAnchorAck {
                status: 1,
                max_routes: u16::MAX,
            },
            WarrenControlMessage::RouteEnded { reason_code: 200 },
            WarrenControlMessage::LeaseRefresh {
                session_token: Some(Box::new(SessionToken(
                    [0x44; warrenguard_wire::SESSION_TOKEN_LEN],
                ))),
            },
            WarrenControlMessage::LeaseRefresh {
                session_token: None,
            },
            WarrenControlMessage::LeaseRefreshAck { status: 250 },
        ] {
            let decoded = try_decode_control(&encode_control(&msg).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(decoded, msg, "{} must round-trip", msg.variant_name());
        }
    }

    /// The control enum exactly as deployed peers still build it, before the
    /// route variants were appended. What a deployed peer does with a new
    /// variant is decided by this decoder, so the compatibility claim of doc
    /// 107 section 7 is tested against it rather than asserted.
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)] // Only decoded, to observe the refusal.
    enum DeployedControlMessage {
        IpRequest {
            prefer_ipv4: Option<[u8; 4]>,
            client_pubkey: Option<[u8; 32]>,
            wants_ipv6: bool,
            pop_sig: Option<PopSignature>,
            wants_daita: bool,
        },
        IpAssign {
            ipv4: [u8; 4],
            prefix_len: u8,
            gateway_ipv4: [u8; 4],
            ipv6: Option<[u8; 16]>,
            prefix_len_v6: u8,
            gateway_ipv6: Option<[u8; 16]>,
            daita_spec: Option<warrenguard_wire::DaitaConfig>,
        },
        IpExhausted,
        Rejected,
        ExitDraining {
            deadline_unix_secs: u64,
            reason_code: u8,
        },
        IpRequestV7 {
            prefer_ipv4: Option<[u8; 4]>,
            wants_ipv6: bool,
            session_tokens: Vec<SessionToken>,
            wants_daita: bool,
        },
        RejectedBanned {
            reason_code: u8,
        },
    }

    #[test]
    fn a_deployed_decoder_refuses_every_route_variant_and_keeps_the_old_ones() {
        let new_variants = [
            WarrenControlMessage::IpRequestRoute {
                prefer_ipv4: None,
                wants_ipv6: false,
                route_locator: blob(0x01),
                wants_daita: false,
            },
            WarrenControlMessage::RouteRejected { reason_code: 1 },
            WarrenControlMessage::RouteAnchorRequest {
                sealed_anchor: blob(0x02),
                session_token: None,
            },
            WarrenControlMessage::RouteAnchorAck {
                status: 0,
                max_routes: 32,
            },
            WarrenControlMessage::RouteEnded { reason_code: 1 },
            WarrenControlMessage::RejectedDeviceLimit,
            WarrenControlMessage::LeaseRefresh {
                session_token: None,
            },
            WarrenControlMessage::LeaseRefreshAck { status: 1 },
            WarrenControlMessage::IpRequestV7Detailed {
                prefer_ipv4: None,
                wants_ipv6: false,
                session_tokens: vec![SessionToken([0x01; warrenguard_wire::SESSION_TOKEN_LEN])],
                wants_daita: false,
            },
            WarrenControlMessage::TokenRejected { reason_code: 1 },
        ];
        for msg in new_variants {
            let bytes = encode_control(&msg).unwrap();
            assert!(
                postcard::from_bytes::<DeployedControlMessage>(&bytes[2..]).is_err(),
                "a deployed peer must fail to decode {} (then drop it), never misread it",
                msg.variant_name()
            );
        }
        // And the appended variants did not renumber the deployed ones.
        let banned =
            encode_control(&WarrenControlMessage::RejectedBanned { reason_code: 3 }).unwrap();
        assert!(matches!(
            postcard::from_bytes::<DeployedControlMessage>(&banned[2..]),
            Ok(DeployedControlMessage::RejectedBanned { reason_code: 3 })
        ));
        let rejected = encode_control(&WarrenControlMessage::Rejected).unwrap();
        assert!(matches!(
            postcard::from_bytes::<DeployedControlMessage>(&rejected[2..]),
            Ok(DeployedControlMessage::Rejected)
        ));
    }

    #[test]
    fn variant_name_never_renders_the_body() {
        let msg = WarrenControlMessage::RouteAnchorRequest {
            sealed_anchor: blob(0x77),
            session_token: Some(Box::new(SessionToken(
                [0x77; warrenguard_wire::SESSION_TOKEN_LEN],
            ))),
        };
        assert_eq!(msg.variant_name(), "RouteAnchorRequest");
        let rendered = format!("{msg:?}");
        assert!(
            !rendered.contains("119, 119"),
            "Debug must not render the sealed blob or the token: {rendered}"
        );
        let refresh = WarrenControlMessage::LeaseRefresh {
            session_token: Some(Box::new(SessionToken(
                [0x77; warrenguard_wire::SESSION_TOKEN_LEN],
            ))),
        };
        assert_eq!(refresh.variant_name(), "LeaseRefresh");
        let rendered = format!("{refresh:?}");
        assert!(
            !rendered.contains("119, 119"),
            "Debug must not render the token: {rendered}"
        );
    }

    // ---- Decoder hygiene ----

    #[test]
    fn non_control_prefix_returns_none() {
        // IPv4 packet (nibble 4), IPv6 packet (nibble 6), DAITA dummy (0xFF):
        // none must be classified as a control message.
        for first in [0x45u8, 0x60, 0xFF] {
            let plaintext = [first, 0x00, 0x00, 0x14];
            assert!(
                try_decode_control(&plaintext)
                    .expect("decode result")
                    .is_none(),
                "first byte 0x{first:02x} must not be classified as control"
            );
        }
    }

    #[test]
    fn unknown_variant_tag_is_a_decode_error_not_a_panic() {
        // A control-marked plaintext whose variant tag is out of range must
        // fail the decode cleanly (never panic, never misread).
        let bogus = [CONTROL_FIRST_BYTE, CONTROL_VERSION_V3, 0x7F, 0x00];
        assert!(matches!(
            try_decode_control(&bogus),
            Err(ControlError::Decode(_))
        ));
    }

    #[test]
    fn trailing_bytes_after_a_valid_message_are_rejected() {
        // One plaintext = exactly one control message. A stale or hostile
        // sender appending bytes after a valid message must be rejected,
        // not silently truncated.
        let mut encoded = encode_control(&WarrenControlMessage::IpExhausted).unwrap();
        encoded.push(0x00);
        assert!(
            matches!(
                try_decode_control(&encoded),
                Err(ControlError::TrailingBytes)
            ),
            "trailing bytes after a valid control message must be a decode error"
        );
    }

    #[test]
    fn retired_version_bytes_are_rejected_loudly() {
        // A stale binary still emits an older version byte. It cannot express
        // whether the traffic-analysis defense is running, so the receiver must
        // surface UnsupportedVersion (loggable) rather than decode an ambiguous
        // schema and leave a session silently undefended.
        for retired in [0x01u8, 0x02] {
            let stale = [CONTROL_FIRST_BYTE, retired, 0x02];
            assert!(
                matches!(
                    try_decode_control(&stale),
                    Err(ControlError::UnsupportedVersion {
                        got,
                        expected: CONTROL_VERSION_V3
                    }) if got == retired
                ),
                "control version 0x{retired:02x} must be refused, not decoded"
            );
        }
    }

    #[test]
    fn too_short_and_unknown_version_are_errors() {
        assert!(matches!(
            try_decode_control(&[CONTROL_FIRST_BYTE]),
            Err(ControlError::TooShort { got: 1 })
        ));
        assert!(matches!(
            try_decode_control(&[CONTROL_FIRST_BYTE, 0x99, 0x00]),
            Err(ControlError::UnsupportedVersion {
                got: 0x99,
                expected: CONTROL_VERSION_V3
            })
        ));
    }
}
