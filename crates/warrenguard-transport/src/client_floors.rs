//! The two floors a client dials under, the seal floor and the TLS
//! key-exchange floor, and the raises a signed document applies to them.
//!
//! Each floor starts at the value the consumer compiles or configures and
//! only ever rises. A deployer that publishes a floor in a signed document
//! (a directory, say) verifies the document, then hands the floor's members
//! to [`SharedClientFloors::apply_signed`]: a member above the floor raises
//! it for the life of the process, a member at or below it is ignored, and a
//! member this build cannot read is refused alone, leaving the other member
//! and the floor as they were. The supervisor reads the shared floors on
//! every dial ([`crate::supervisor::SupervisorConfig::signed_floors`]), so a
//! raise reaches the next dial of a running session, never one already
//! established.

use std::sync::Arc;

use parking_lot::Mutex;
use warrenguard_multihop::{FloorChange, KemSuite, KemSuiteError, SealFloor};
use warrenguard_tls::{KxFloor, KxFloorChange, UnknownKxFloor};

/// The seal floor and the TLS key-exchange floor of one client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientFloors {
    seal: SealFloor,
    tls_kx: KxFloor,
}

impl ClientFloors {
    /// The floors at the values the consumer compiles or configures.
    #[must_use]
    pub const fn compiled(seal: KemSuite, tls_kx: KxFloor) -> Self {
        Self {
            seal: SealFloor::compiled(seal),
            tls_kx,
        }
    }

    /// The weakest suite a session may be sealed with now.
    #[must_use]
    pub const fn seal(self) -> KemSuite {
        self.seal.suite()
    }

    /// The weakest TLS key exchange a dialed connection may settle on now.
    #[must_use]
    pub const fn tls_kx(self) -> KxFloor {
        self.tls_kx
    }

    /// The floors a dial configured at `self` starts under: each one raised
    /// to the shared floor `signed` holds now where that one is higher.
    #[must_use]
    pub fn raised_by(self, signed: Option<&SharedClientFloors>) -> Self {
        let Some(signed) = signed else {
            return self;
        };
        let now = signed.current();
        Self::compiled(self.seal().max(now.seal()), self.tls_kx.max(now.tls_kx))
    }

    /// Apply the members of a verified signed floor: `min_seal_suite` by
    /// its `KemSuite` registry id, `min_tls_kx` by its [`KxFloor::name`].
    /// An absent member leaves its floor alone.
    #[must_use = "a refused member says this build is outdated for it; report it"]
    pub fn apply_signed(
        &mut self,
        min_seal_suite: Option<u16>,
        min_tls_kx: Option<&str>,
    ) -> SignedFloorOutcome {
        SignedFloorOutcome {
            seal: min_seal_suite.map(|id| self.seal.raise_signed(id)),
            tls_kx: min_tls_kx.map(|name| self.tls_kx.raise_signed(name)),
        }
    }
}

/// What applying a signed floor did, member by member; `None` for a member
/// the document did not carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignedFloorOutcome {
    /// The seal floor member: raised, kept, or refused for a suite this
    /// build does not implement.
    pub seal: Option<Result<FloorChange, KemSuiteError>>,
    /// The key-exchange floor member: raised, kept, or refused for a name
    /// this build does not know.
    pub tls_kx: Option<Result<KxFloorChange, UnknownKxFloor>>,
}

impl SignedFloorOutcome {
    /// Whether a member raised its floor.
    #[must_use]
    pub fn raised(&self) -> bool {
        matches!(self.seal, Some(Ok(FloorChange::Raised { .. })))
            || matches!(self.tls_kx, Some(Ok(KxFloorChange::Raised { .. })))
    }

    /// Whether a member named a value this build cannot read: the build is
    /// outdated for that member, and the consumer says so.
    #[must_use]
    pub fn refused(&self) -> bool {
        matches!(self.seal, Some(Err(_))) || matches!(self.tls_kx, Some(Err(_)))
    }
}

/// [`ClientFloors`] shared between the code that verifies signed documents
/// and every dial of the client. Clones share one value.
#[derive(Debug, Clone)]
pub struct SharedClientFloors(Arc<Mutex<ClientFloors>>);

impl SharedClientFloors {
    /// A shared holder starting at `compiled`.
    #[must_use]
    pub fn new(compiled: ClientFloors) -> Self {
        Self(Arc::new(Mutex::new(compiled)))
    }

    /// The floors now.
    #[must_use]
    pub fn current(&self) -> ClientFloors {
        *self.0.lock()
    }

    /// [`ClientFloors::apply_signed`] on the shared value.
    #[must_use = "a refused member says this build is outdated for it; report it"]
    pub fn apply_signed(
        &self,
        min_seal_suite: Option<u16>,
        min_tls_kx: Option<&str>,
    ) -> SignedFloorOutcome {
        self.0.lock().apply_signed(min_seal_suite, min_tls_kx)
    }

    /// Whether `self` and `other` are clones of one holder, so a raise
    /// applied through one is read through the other.
    #[must_use]
    pub fn shares(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// The one holder of this process, for a consumer whose directory
    /// reader and dialers have no common owner (an app's daemon, its mobile
    /// bridges). It starts at the weakest floors, so it holds only what
    /// signed documents raised: each dial takes the higher of it and the
    /// floors its own configuration names
    /// ([`crate::supervisor::SupervisorConfig::signed_floors`]).
    #[must_use]
    pub fn process() -> &'static Self {
        static PROCESS: std::sync::OnceLock<SharedClientFloors> = std::sync::OnceLock::new();
        PROCESS.get_or_init(|| Self::new(ClientFloors::compiled(KemSuite::ALL[0], KxFloor::ALL[0])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_process_holder_starts_at_the_weakest_floors_and_is_shared() {
        let first = SharedClientFloors::process();
        assert_eq!(
            first.current(),
            ClientFloors::compiled(KemSuite::Dhkem, KxFloor::Classical),
            "it holds only what signed documents raised"
        );
        assert!(first.shares(&SharedClientFloors::process().clone()));
        assert!(!first.shares(&SharedClientFloors::new(first.current())));
    }

    fn lowest() -> ClientFloors {
        ClientFloors::compiled(KemSuite::ALL[0], KxFloor::Classical)
    }

    #[test]
    fn a_signed_floor_raise_is_applied_and_a_signed_floor_drop_is_ignored() {
        let floors = SharedClientFloors::new(lowest());
        let dial_side = floors.clone();

        let raised = floors.apply_signed(Some(KemSuite::XWing768.id()), Some("hybrid"));
        assert_eq!(
            raised.seal,
            Some(Ok(FloorChange::Raised {
                from: KemSuite::Dhkem,
                to: KemSuite::XWing768
            }))
        );
        assert_eq!(
            raised.tls_kx,
            Some(Ok(KxFloorChange::Raised {
                from: KxFloor::Classical,
                to: KxFloor::Hybrid
            }))
        );
        assert!(raised.raised() && !raised.refused());
        assert_eq!(
            dial_side.current(),
            ClientFloors::compiled(KemSuite::XWing768, KxFloor::Hybrid),
            "the dial side reads the raise"
        );

        let dropped = floors.apply_signed(Some(KemSuite::Dhkem.id()), Some("classical"));
        assert_eq!(dropped.seal, Some(Ok(FloorChange::Kept)));
        assert_eq!(dropped.tls_kx, Some(Ok(KxFloorChange::Kept)));
        assert!(!dropped.raised());
        assert_eq!(
            dial_side.current(),
            ClientFloors::compiled(KemSuite::XWing768, KxFloor::Hybrid),
            "a later document naming lower floors lowers nothing"
        );
    }

    #[test]
    fn a_dial_takes_the_higher_of_its_configured_and_the_shared_floor_each() {
        let configured = ClientFloors::compiled(KemSuite::XWing768, KxFloor::Classical);
        assert_eq!(configured.raised_by(None), configured);
        let shared = SharedClientFloors::new(lowest());
        assert_eq!(configured.raised_by(Some(&shared)), configured);
        let _ = shared.apply_signed(None, Some("hybrid"));
        assert_eq!(
            configured.raised_by(Some(&shared)),
            ClientFloors::compiled(KemSuite::XWing768, KxFloor::Hybrid),
            "the lower shared seal floor lowers nothing, the higher key exchange raises"
        );
    }

    #[test]
    fn an_absent_member_leaves_its_floor_alone() {
        let mut floors = lowest();
        let outcome = floors.apply_signed(None, Some("hybrid"));
        assert_eq!(outcome.seal, None);
        assert_eq!(floors.seal(), KemSuite::Dhkem);
        assert_eq!(floors.tls_kx(), KxFloor::Hybrid);

        let outcome = floors.apply_signed(Some(KemSuite::XWing768.id()), None);
        assert_eq!(outcome.tls_kx, None);
        assert_eq!(floors.seal(), KemSuite::XWing768);
    }

    #[test]
    fn an_unreadable_member_is_refused_alone_and_the_other_still_applies() {
        let mut floors = lowest();
        let outcome = floors.apply_signed(Some(0x7777), Some("hybrid"));
        assert_eq!(outcome.seal, Some(Err(KemSuiteError::Unknown(0x7777))));
        assert_eq!(
            outcome.tls_kx,
            Some(Ok(KxFloorChange::Raised {
                from: KxFloor::Classical,
                to: KxFloor::Hybrid
            }))
        );
        assert!(outcome.refused() && outcome.raised());
        assert_eq!(floors.seal(), KemSuite::Dhkem);
        assert_eq!(floors.tls_kx(), KxFloor::Hybrid);

        let outcome = floors.apply_signed(Some(KemSuite::XWing768.id()), Some("hybrid-1024"));
        assert_eq!(outcome.tls_kx, Some(Err(UnknownKxFloor)));
        assert_eq!(floors.seal(), KemSuite::XWing768);
        assert_eq!(floors.tls_kx(), KxFloor::Hybrid);
    }
}
