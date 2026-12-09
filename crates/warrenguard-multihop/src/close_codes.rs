//! QUIC application close codes for multi-hop session rejections.
//!
//! The exit closes a connection when it definitively refuses a client
//! (e.g. the client pubkey is not on the subscription allowlist, or the
//! exit's IP pool is exhausted). The client maps the close back to a
//! [`RejectionReason`] so the supervisor can distinguish a *policy*
//! rejection (which will keep failing until the user's state changes)
//! from a *transient* network loss (which is worth an immediate
//! reconnect).
//!
//! **Anti-oracle invariant**: the exit's TLS peer on a multi-hop
//! connection is the RELAY, which is hostile by threat model. Every
//! policy rejection therefore closes with ONE opaque code
//! ([`WARREN_MH_REJECTED`]) and EMPTY reason bytes, so the relay cannot
//! learn the client's subscription status (not-allowlisted vs
//! pool-exhausted) and correlate it with the client's source IP. The
//! cause detail travels to the CLIENT only, HPKE-sealed, as a
//! `WarrenControlMessage::Rejected` / `IpExhausted` reply on the setup
//! stream before the close (see [`RejectionReason::from_sealed_detail`]).
//!
//! These codes are the wire contract between the exit and the
//! client. They live here, in the shared protocol crate, so the
//! two sides cannot drift. Codes are spelled out as `u32` rather than
//! `quinn::VarInt` because this crate has no quinn dependency; both call
//! sites convert at the boundary.
//!
//! Value scheme: ASCII tags so a code is recognizable in a capture.
//! `0x57_4D_xx_xx` is `"WM.."` (Warren Multi-hop). Never reuse a value
//! for a different meaning; append new ones instead. Retired values
//! (never to be reassigned): `0x57_4D_41_31` (`"WMA1"`, per-cause
//! not-allowlisted) and `0x57_4D_49_31` (`"WMI1"`, per-cause
//! ip-exhausted), both replaced by the single opaque
//! [`WARREN_MH_REJECTED`].

/// Single opaque policy-rejection close code. Sent for EVERY definitive
/// policy refusal (not-allowlisted, missing/invalid proof of possession,
/// IP pool exhausted) with empty reason bytes, so the relay cannot
/// distinguish causes. ASCII `"WMR1"`.
pub const WARREN_MH_REJECTED: u32 = 0x57_4D_52_31;

/// Client-initiated forced reconnect: the migration watchdog (or any
/// supervisor consumer) closes its own relay connection so the
/// supervisor redials from a fresh socket after a network change the
/// QUIC path could not migrate across. This is NOT a policy rejection
/// and must never map to a [`RejectionReason`]: mapping it would trip
/// the supervisor's fatal path and turn a routine fallback into a
/// terminal tunnel error. ASCII `"WMF1"`.
pub const WARREN_MH_FORCED_RECONNECT: u32 = 0x57_4D_46_31;

/// Drain-deadline hard-close (ADR 36, smooth exit maintenance). The exit
/// is going down for maintenance: it first emits a soft, HPKE-sealed
/// [`WarrenControlMessage::ExitDraining`] advisory carrying the deadline,
/// giving the client time to make-before-break onto another exit. At the
/// deadline, any connection still attached is closed with THIS code as a
/// backstop. Like [`WARREN_MH_FORCED_RECONNECT`] it is operational, NOT a
/// policy rejection, so it must never map to a [`RejectionReason`]. It is
/// distinct from `FORCED_RECONNECT` so the client re-selects a DIFFERENT
/// exit instead of redialing the one that is draining. ASCII `"WMD1"`.
pub const WARREN_MH_DRAINING: u32 = 0x57_4D_44_31;

/// The exit ended a session admitted on an anonymous token because its
/// fleet-wide lease belongs to a past epoch and the client did not present a
/// token of the current one within the exit's grace window. Sent after the
/// sealed `LeaseRefreshAck{expired}`. Operational like
/// [`WARREN_MH_FORCED_RECONNECT`], NOT a policy rejection: it never maps to a
/// [`RejectionReason`], so a client redials the same exit with a token of the
/// current epoch, and a client that predates it reads an unknown code, which
/// it treats the same way. The relay learns that the exit ended the session
/// near an epoch boundary, which the timing of the close already shows.
/// ASCII `"WML1"`.
pub const WARREN_MH_LEASE_EXPIRED: u32 = 0x57_4D_4C_31;

/// A definitive, policy-level reason an exit refused a multi-hop
/// session. Distinct from a transient network loss: a rejection will
/// recur on an immediate redial, so the supervisor surfaces it upward
/// instead of spinning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectionReason {
    /// Client not authorized: pubkey absent from the exit allowlist, or
    /// the proof of possession was missing/invalid. Learned from the
    /// HPKE-sealed `Rejected` detail (never from the close code, which
    /// is opaque by design).
    NotAllowlisted,
    /// Client explicitly REVOKED (banned): its pubkey is on the exit's
    /// signed CRL. Learned from the HPKE-sealed `RejectedBanned` detail.
    /// Distinct from [`Self::NotAllowlisted`] (renew) so the client can
    /// show a suspension message; fatal like it (no other exit helps, the
    /// CRL is fleet-wide). Carries the opaque, product-defined ban-reason
    /// code the exit sealed (see
    /// [`crate::WarrenControlMessage::RejectedBanned`]): the engine does not
    /// interpret it, the client maps it to a specific localized message and
    /// treats `0` (and any unrecognized code) as a generic suspension.
    Banned(u8),
    /// Exit IP pool exhausted. Learned from the HPKE-sealed
    /// `IpExhausted` detail.
    IpExhausted,
    /// The account already holds the deployer's maximum of simultaneous
    /// wallet-signed sessions, or the deployer no longer admits them for it.
    /// Learned from the HPKE-sealed `RejectedDeviceLimit` detail. Fatal: the
    /// count is the account's own, so another exit is unlikely to answer
    /// differently until one of its other sessions ends.
    DeviceLimit,
    /// The exit verified the presented token but its serial is leased to a
    /// live session elsewhere, which is another device of the same wallet.
    /// Learned from the HPKE-sealed `TokenRejected` detail, which an exit
    /// sends only in answer to an `IpRequestV7Detailed`. A token refusal: a
    /// client walking a stack presents its next token, and reports
    /// [`Self::DeviceLimit`] once every token was refused this way.
    SerialInUse,
    /// The exit refused every token of the stack a client walked, and none
    /// of those refusals said why: the exit predates `TokenRejected`, or the
    /// detail was lost. Each token either did not verify or had its serial in
    /// use elsewhere, and the client cannot tell which. Fatal like
    /// [`Self::NotAllowlisted`]; a deployer that knows the subscription is
    /// active reads it as the device limit. Never a sealed detail: the
    /// supervisor's verdict on a whole stack.
    TokensRefusedWithoutReason,
    /// The device clock is further than [`crate::SETUP_CLOCK_SKEW_SECS`]
    /// from the exit's. Learned from the HPKE-sealed `SetupRefused` detail
    /// (code `1`). [`warrenguard_wire::Retryability::RetryReselect`], not
    /// fatal: the wrong clock may be this exit's, and one such exit must not
    /// stop every client. The engine supervisor does not reselect itself, so
    /// the consumer must, and [`ClockSkewTally`] carries the rule: record
    /// each `ClockSkew` with its exit and follow the verdict, which turns into
    /// [`warrenguard_wire::FatalCause::ClockSkew`] once a second, different
    /// exit refused; the consumer then tells the user to set the device clock
    /// to automatic (never an account message). The time the
    /// client sends comes from `SupervisorConfig::setup_clock`, which a
    /// consumer that corrects its clock from the API should wire to the same
    /// source.
    ClockSkew,
    /// The exit had already seen a setup under this session's key. Learned
    /// from the HPKE-sealed `SetupRefused` detail (code `2`). An honest client
    /// never presents a key twice, so only a party that copied the setup
    /// frame on the way (the entry relay) can cause it: reselect.
    SetupReplayed,
    /// The exit refuses the suite the setup was sealed with: its seal floor
    /// is above it. Learned from the HPKE-sealed `SetupRefused` detail (code
    /// `4`). A build without the post-quantum seal can seal nothing stronger,
    /// so it is fatal there ([`warrenguard_wire::FatalCause::UpdateRequired`]).
    /// A build with it sealed classically only because the descriptor it
    /// holds for this exit carries no ML-KEM key (a stale list, or an exit
    /// that raised its floor without publishing one): it reselects, since
    /// another exit offers a key.
    SealSuiteBelowFloor,
    /// The exit closed with the opaque policy-rejection code but the
    /// sealed detail did not arrive (e.g. the reply stream was cut).
    /// Definitive all the same: an immediate redial would hit the same
    /// refusal.
    PolicyRefused,
}

impl RejectionReason {
    /// Map a QUIC application close code to a [`RejectionReason`], or
    /// `None` if the code is not the multi-hop policy-rejection code (a
    /// benign or unrecognized close). The code is opaque on purpose, so
    /// this always yields [`Self::PolicyRefused`]; callers upgrade it to
    /// a specific reason from the sealed detail when one arrived (see
    /// [`Self::from_sealed_detail`]).
    #[must_use]
    pub fn from_close_code(code: u32) -> Option<Self> {
        (code == WARREN_MH_REJECTED).then_some(Self::PolicyRefused)
    }

    /// The QUIC application close code the exit sends for this reason:
    /// always the single opaque [`WARREN_MH_REJECTED`] (anti-oracle, see
    /// the module docs).
    #[must_use]
    pub fn close_code(self) -> u32 {
        WARREN_MH_REJECTED
    }

    /// Map the HPKE-sealed rejection detail the exit wrote on the setup
    /// stream before closing to a specific [`RejectionReason`]. `None`
    /// for any control message that is not a rejection detail (e.g. a
    /// normal `IpAssign`).
    #[must_use]
    pub fn from_sealed_detail(msg: &crate::WarrenControlMessage) -> Option<Self> {
        match msg {
            crate::WarrenControlMessage::Rejected => Some(Self::NotAllowlisted),
            crate::WarrenControlMessage::RejectedBanned { reason_code } => {
                Some(Self::Banned(*reason_code))
            }
            crate::WarrenControlMessage::IpExhausted => Some(Self::IpExhausted),
            crate::WarrenControlMessage::RejectedDeviceLimit => Some(Self::DeviceLimit),
            // A code this build does not know reads as a token that did not
            // verify, like the plain `Rejected`.
            crate::WarrenControlMessage::TokenRejected { reason_code } => {
                Some(match crate::TokenRejectCode::from_code(*reason_code) {
                    crate::TokenRejectCode::SerialInUse => Self::SerialInUse,
                    _ => Self::NotAllowlisted,
                })
            }
            // A code this build does not know reads as the plain refusal.
            crate::WarrenControlMessage::SetupRefused { reason_code } => {
                Some(match crate::SetupRefusalCode::from_code(*reason_code) {
                    crate::SetupRefusalCode::ClockSkew => Self::ClockSkew,
                    crate::SetupRefusalCode::Replayed => Self::SetupReplayed,
                    crate::SetupRefusalCode::SealSuiteBelowFloor => Self::SealSuiteBelowFloor,
                    // A capacity refusal of this exit, like a full pool.
                    crate::SetupRefusalCode::Busy => Self::IpExhausted,
                    _ => Self::NotAllowlisted,
                })
            }
            crate::WarrenControlMessage::IpRequest { .. }
            | crate::WarrenControlMessage::IpRequestDated { .. }
            | crate::WarrenControlMessage::IpRequestV7Dated { .. }
            | crate::WarrenControlMessage::IpRequestRouteDated { .. }
            // Session upkeep on the data plane, never a setup answer.
            | crate::WarrenControlMessage::SessionRekey { .. }
            | crate::WarrenControlMessage::IpRequestV7 { .. }
            | crate::WarrenControlMessage::IpRequestV7Detailed { .. }
            | crate::WarrenControlMessage::IpAssign { .. }
            // A drain advisory is operational, not a setup rejection: it
            // must NOT map to a fatal RejectionReason (same contract as
            // WARREN_MH_FORCED_RECONNECT), or the supervisor would treat a
            // routine maintenance migration as a terminal tunnel error.
            | crate::WarrenControlMessage::ExitDraining { .. }
            // A route refusal is not fatal to anything but that route: the
            // route admission path reads it itself and falls back to a token
            // route, so it never becomes a session-wide rejection.
            | crate::WarrenControlMessage::RouteRejected { .. }
            | crate::WarrenControlMessage::IpRequestRoute { .. }
            | crate::WarrenControlMessage::RouteAnchorRequest { .. }
            | crate::WarrenControlMessage::IpRequestRouteV2Dated { .. }
            | crate::WarrenControlMessage::RouteAnchorRequestPart { .. }
            | crate::WarrenControlMessage::RouteAnchorAck { .. }
            | crate::WarrenControlMessage::RouteEnded { .. }
            // A lease refresh is session upkeep; its `expired` status
            // precedes an operational close the client redials after.
            | crate::WarrenControlMessage::LeaseRefresh { .. }
            | crate::WarrenControlMessage::LeaseRefreshAck { .. } => None,
        }
    }

    /// Short stable label for logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAllowlisted => "not-allowlisted",
            Self::Banned(_) => "banned",
            Self::IpExhausted => "ip-pool-exhausted",
            Self::DeviceLimit => "device-limit",
            Self::SerialInUse => "serial-in-use",
            Self::TokensRefusedWithoutReason => "tokens-refused-without-reason",
            Self::ClockSkew => "clock-skew",
            Self::SetupReplayed => "setup-replayed",
            Self::SealSuiteBelowFloor => "seal-suite-below-floor",
            Self::PolicyRefused => "policy-refused",
        }
    }

    /// The engine's supervisor-facing verdict for this rejection.
    ///
    /// Not-allowlisted and the opaque policy refusal are fatal: the account is
    /// unauthorized (or the cause is unknown and definitive), and no other exit
    /// resolves it. Pool exhaustion is NOT fatal and NOT worth redialing the
    /// same exit: it is not the client's fault and a different exit likely has
    /// capacity, so it reselects, exactly like a drain. This is the single home
    /// for the `WARREN_NO_CAPACITY` exhaustion classification.
    #[must_use]
    pub fn retryability(self) -> warrenguard_wire::Retryability {
        use warrenguard_wire::{FatalCause, Retryability};
        match self {
            Self::NotAllowlisted | Self::TokensRefusedWithoutReason => {
                Retryability::Fatal(FatalCause::NotAuthorized)
            }
            // The reason code carries no retry semantics: every ban is fatal
            // and fleet-wide. It only refines the user-facing message
            // (surfaced separately by the client), so FatalCause stays a plain
            // marker and does not carry the code.
            Self::Banned(_) => Retryability::Fatal(FatalCause::Banned),
            Self::PolicyRefused => Retryability::Fatal(FatalCause::PolicyRefused),
            Self::DeviceLimit => Retryability::Fatal(FatalCause::DeviceLimit),
            // As the last word on a stack, see the variant.
            Self::SerialInUse => Retryability::Fatal(FatalCause::DeviceLimit),
            Self::IpExhausted => Retryability::RetryReselect,
            // See the variant: the consumer reselects and decides on a second
            // exit's answer.
            Self::ClockSkew => Retryability::RetryReselect,
            // Not the account: a party on the path copied the setup frame.
            // Another entry is the way around it.
            Self::SetupReplayed => Retryability::RetryReselect,
            Self::SealSuiteBelowFloor => seal_suite_below_floor_verdict(),
        }
    }
}

/// The verdict on [`RejectionReason::SealSuiteBelowFloor`], which depends on
/// whether this build can seal with a stronger suite at all.
pub(crate) const fn seal_suite_below_floor_verdict() -> warrenguard_wire::Retryability {
    if cfg!(feature = "pq-hpke") {
        warrenguard_wire::Retryability::RetryReselect
    } else {
        warrenguard_wire::Retryability::Fatal(warrenguard_wire::FatalCause::UpdateRequired)
    }
}

/// The rule that turns [`RejectionReason::ClockSkew`] into a verdict on the
/// device: one exit refusing the clock may be that exit's own clock, two
/// different exits refusing it mean the device's is wrong. A supervisor lives
/// for one connection and cannot count exits, so the consumer keeps one tally
/// across its redials, records every `ClockSkew` with the exit that answered
/// it, and calls [`Self::admitted`] on every admitted setup.
#[derive(Debug, Clone, Default)]
pub struct ClockSkewTally {
    first: Option<warrenguard_wire::ExitId>,
    blamed: bool,
}

impl ClockSkewTally {
    /// No refusal recorded.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that `exit` refused the setup for its time, and return what
    /// the consumer does next: reselect while a single exit refused it,
    /// [`warrenguard_wire::FatalCause::ClockSkew`] once a second, different
    /// exit did (and until [`Self::admitted`]).
    #[must_use]
    pub fn record(&mut self, exit: warrenguard_wire::ExitId) -> warrenguard_wire::Retryability {
        use warrenguard_wire::{FatalCause, Retryability};
        match self.first {
            Some(first) if first != exit => self.blamed = true,
            Some(_) => {}
            None => self.first = Some(exit),
        }
        if self.blamed {
            Retryability::Fatal(FatalCause::ClockSkew)
        } else {
            Retryability::RetryReselect
        }
    }

    /// A setup was admitted: the clock was good enough for that exit, so
    /// earlier refusals no longer count.
    pub fn admitted(&mut self) {
        *self = Self::default();
    }
}

impl core::fmt::Display for RejectionReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WarrenControlMessage;

    #[test]
    fn the_clock_is_blamed_only_once_two_different_exits_refused_it() {
        use warrenguard_wire::{ExitId, FatalCause, Retryability};
        let (a, b, c) = (
            ExitId::from_bytes([0xA1; 16]),
            ExitId::from_bytes([0xB2; 16]),
            ExitId::from_bytes([0xC3; 16]),
        );
        let mut tally = ClockSkewTally::new();
        assert_eq!(tally.record(a), Retryability::RetryReselect);
        assert_eq!(
            tally.record(a),
            Retryability::RetryReselect,
            "the same exit twice is still one exit's clock"
        );
        assert_eq!(
            tally.record(b),
            Retryability::Fatal(FatalCause::ClockSkew),
            "a second exit says the same: the device clock is wrong"
        );
        assert_eq!(tally.record(c), Retryability::Fatal(FatalCause::ClockSkew));
        tally.admitted();
        assert_eq!(
            tally.record(b),
            Retryability::RetryReselect,
            "an admitted setup proved the clock good somewhere: start over"
        );
    }

    #[test]
    fn every_rejection_reason_closes_with_the_same_opaque_code() {
        // Anti-oracle: a hostile relay must not be able to distinguish
        // rejection causes by close code. If this test fails, someone
        // reintroduced per-cause codes on the relay-facing branch.
        for reason in [
            RejectionReason::NotAllowlisted,
            RejectionReason::Banned(0),
            RejectionReason::IpExhausted,
            RejectionReason::DeviceLimit,
            RejectionReason::SerialInUse,
            RejectionReason::TokensRefusedWithoutReason,
            RejectionReason::ClockSkew,
            RejectionReason::SetupReplayed,
            RejectionReason::SealSuiteBelowFloor,
            RejectionReason::PolicyRefused,
        ] {
            assert_eq!(
                reason.close_code(),
                WARREN_MH_REJECTED,
                "ANTI-ORACLE: {reason} must close with the single opaque code"
            );
        }
    }

    #[test]
    fn opaque_close_code_maps_to_a_generic_policy_refusal() {
        assert_eq!(
            RejectionReason::from_close_code(WARREN_MH_REJECTED),
            Some(RejectionReason::PolicyRefused),
            "the opaque code alone yields the generic reason; the sealed detail refines it"
        );
    }

    #[test]
    fn unknown_and_retired_close_codes_are_not_rejections() {
        assert_eq!(RejectionReason::from_close_code(0), None);
        assert_eq!(RejectionReason::from_close_code(0xDEAD_BEEF), None);
        // Retired per-cause codes ("WMA1" / "WMI1") are gone for good:
        // both binaries redeploy together, so nothing emits them and a
        // client must not map them anymore.
        assert_eq!(RejectionReason::from_close_code(0x57_4D_41_31), None);
        assert_eq!(RejectionReason::from_close_code(0x57_4D_49_31), None);
    }

    #[test]
    fn forced_reconnect_is_never_a_rejection() {
        // The watchdog's self-inflicted close must look like a transient
        // loss to the supervisor (redial), not a policy rejection (fatal).
        assert_eq!(
            RejectionReason::from_close_code(WARREN_MH_FORCED_RECONNECT),
            None
        );
    }

    #[test]
    fn draining_is_never_a_rejection() {
        // The drain-deadline hard-close (ADR 36) is operational, not a
        // policy refusal: the client already got the soft ExitDraining
        // advisory and should re-select a DIFFERENT exit. Mapping it to a
        // RejectionReason would trip the supervisor's fatal path and turn a
        // routine maintenance migration into a terminal tunnel error.
        assert_eq!(RejectionReason::from_close_code(WARREN_MH_DRAINING), None);
    }

    #[test]
    fn an_expired_lease_is_never_a_rejection_and_keeps_its_own_code() {
        // Mapping it to a RejectionReason would turn an hourly lease upkeep
        // into a terminal tunnel error instead of a redial on a fresh token.
        assert_eq!(
            RejectionReason::from_close_code(WARREN_MH_LEASE_EXPIRED),
            None
        );
        assert_eq!(WARREN_MH_LEASE_EXPIRED, 0x57_4D_4C_31, "\"WML1\" is frozen");
        for other in [
            WARREN_MH_REJECTED,
            WARREN_MH_FORCED_RECONNECT,
            WARREN_MH_DRAINING,
        ] {
            assert_ne!(WARREN_MH_LEASE_EXPIRED, other);
        }
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::LeaseRefreshAck {
                status: 6
            }),
            None
        );
    }

    #[test]
    fn draining_close_code_is_distinct_and_stable() {
        // The wire contract: "WMD1". Distinct from every other multi-hop
        // code so the client maps it to "exit is draining, migrate away"
        // rather than "reconnect to the same exit" (FORCED_RECONNECT) or
        // "policy refused" (REJECTED).
        assert_eq!(WARREN_MH_DRAINING, 0x57_4D_44_31);
        assert_ne!(WARREN_MH_DRAINING, WARREN_MH_REJECTED);
        assert_ne!(WARREN_MH_DRAINING, WARREN_MH_FORCED_RECONNECT);
    }

    #[test]
    fn rejection_verdicts_are_pinned_per_cause() {
        use warrenguard_wire::{FatalCause, Retryability};
        // Fatal set: an unauthorized account (or an opaque definitive refusal)
        // must STOP the supervisor, never loop as a reconnect. If this flips to
        // a retryable verdict, a rejected user spins "Reconnecting" forever.
        assert_eq!(
            RejectionReason::NotAllowlisted.retryability(),
            Retryability::Fatal(FatalCause::NotAuthorized),
            "not-allowlisted must be fatal (unauthorized account)"
        );
        assert_eq!(
            RejectionReason::PolicyRefused.retryability(),
            Retryability::Fatal(FatalCause::PolicyRefused),
            "an opaque policy refusal is definitive, so fatal"
        );
        // A ban is definitive and fleet-wide (signed CRL): fatal, and it maps
        // to the distinct Banned cause so the app shows a suspension message
        // instead of a renew prompt.
        assert_eq!(
            RejectionReason::Banned(0).retryability(),
            Retryability::Fatal(FatalCause::Banned),
            "a CRL ban must be fatal and carry the distinct Banned cause"
        );
        // The verdict is independent of the (message-only) reason code: a
        // specialized ban is exactly as fatal as an unspecified one.
        assert_eq!(
            RejectionReason::Banned(1).retryability(),
            Retryability::Fatal(FatalCause::Banned),
            "the reason code must not change the fatal verdict"
        );
        // A device limit is the account's own other sessions, counted
        // fleet-wide: another exit meets the same count, so it is fatal, and
        // its distinct cause keeps it from reading as an expired subscription.
        assert_eq!(
            RejectionReason::DeviceLimit.retryability(),
            Retryability::Fatal(FatalCause::DeviceLimit),
            "a device limit must be fatal and carry the distinct DeviceLimit cause"
        );
        // Exhaustion is a capacity issue on THIS exit, not the account: reselect.
        assert_eq!(
            RejectionReason::IpExhausted.retryability(),
            Retryability::RetryReselect,
            "pool exhaustion must reselect another exit, not surface fatal"
        );
    }

    #[test]
    fn sealed_detail_refines_the_generic_reason() {
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::Rejected),
            Some(RejectionReason::NotAllowlisted)
        );
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::RejectedBanned {
                reason_code: 0
            }),
            Some(RejectionReason::Banned(0)),
            "the sealed RejectedBanned detail refines the opaque close into a ban"
        );
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::RejectedBanned {
                reason_code: 7
            }),
            Some(RejectionReason::Banned(7)),
            "the sealed ban-reason code must reach the client-side RejectionReason intact"
        );
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::IpExhausted),
            Some(RejectionReason::IpExhausted)
        );
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::RejectedDeviceLimit),
            Some(RejectionReason::DeviceLimit),
            "the sealed device limit detail refines the opaque close into a device limit"
        );
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::TokenRejected {
                reason_code: 1
            }),
            Some(RejectionReason::SerialInUse),
            "a token whose serial another device holds is told apart from an invalid one"
        );
        for unspecified in [0u8, 200] {
            assert_eq!(
                RejectionReason::from_sealed_detail(&WarrenControlMessage::TokenRejected {
                    reason_code: unspecified
                }),
                Some(RejectionReason::NotAllowlisted),
                "token refusal code {unspecified} reads as a token that did not verify"
            );
        }
        let assign = WarrenControlMessage::IpAssign {
            ipv4: [10, 66, 0, 2],
            prefix_len: 24,
            gateway_ipv4: [10, 66, 0, 1],
            ipv6: None,
            prefix_len_v6: 0,
            gateway_ipv6: None,
            daita_spec: None,
        };
        assert_eq!(
            RejectionReason::from_sealed_detail(&assign),
            None,
            "a normal IpAssign must never read as a rejection"
        );
    }

    #[test]
    fn a_dated_setup_refusal_names_the_clock_or_the_replay() {
        use warrenguard_wire::Retryability;
        let read = |code| {
            RejectionReason::from_sealed_detail(&WarrenControlMessage::SetupRefused {
                reason_code: code,
            })
        };
        assert_eq!(read(1), Some(RejectionReason::ClockSkew));
        assert_eq!(
            RejectionReason::ClockSkew.retryability(),
            Retryability::RetryReselect,
            "one exit with a wrong clock must not stop the client: another exit decides"
        );
        assert_eq!(
            read(3),
            Some(RejectionReason::IpExhausted),
            "a busy exit is a capacity refusal, like a full pool"
        );
        assert_eq!(
            read(3).map(RejectionReason::retryability),
            Some(Retryability::RetryReselect)
        );
        assert_eq!(read(2), Some(RejectionReason::SetupReplayed));
        assert_eq!(
            RejectionReason::SetupReplayed.retryability(),
            Retryability::RetryReselect,
            "a replayed setup key is the path's doing, not the account's: reselect"
        );
        for unspecified in [0u8, 77] {
            assert_eq!(
                read(unspecified),
                Some(RejectionReason::NotAllowlisted),
                "code {unspecified} reads as the plain refusal"
            );
        }
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::SessionRekey {
                new_encapsulated_key: [0; 32],
                new_epoch: 1,
            }),
            None
        );
    }

    #[test]
    fn a_route_refusal_is_never_a_session_rejection() {
        // The route path falls back to a token route on it; reading it as a
        // RejectionReason would surface a fatal tunnel error instead.
        for code in 0..=4 {
            assert_eq!(
                RejectionReason::from_sealed_detail(&WarrenControlMessage::RouteRejected {
                    reason_code: code
                }),
                None
            );
        }
        assert_eq!(
            RejectionReason::from_sealed_detail(&WarrenControlMessage::RouteEnded {
                reason_code: 1
            }),
            None
        );
    }

    #[test]
    fn a_seal_suite_refusal_reads_as_an_update_requirement() {
        use warrenguard_wire::{FatalCause, Retryability};
        let reason =
            RejectionReason::from_sealed_detail(&crate::WarrenControlMessage::SetupRefused {
                reason_code: crate::SetupRefusalCode::SealSuiteBelowFloor.code(),
            });
        assert_eq!(reason, Some(RejectionReason::SealSuiteBelowFloor));
        // A build that seals post-quantum was handed a descriptor without a
        // key for this exit: another exit is the way around it. A build that
        // cannot seal post-quantum needs an update.
        let expected = if cfg!(feature = "pq-hpke") {
            Retryability::RetryReselect
        } else {
            Retryability::Fatal(FatalCause::UpdateRequired)
        };
        assert_eq!(
            RejectionReason::SealSuiteBelowFloor.retryability(),
            expected
        );
        assert_eq!(
            RejectionReason::SealSuiteBelowFloor.as_str(),
            "seal-suite-below-floor"
        );
    }
}
