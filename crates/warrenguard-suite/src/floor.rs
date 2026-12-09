//! The seal floor a sender holds (plan rule R6): the weakest [`KemSuite`] it
//! seals with.
//!
//! The floor starts at a compiled value ([`KemSuite::DEFAULT_FLOOR`] unless a
//! consumer names another) and only ever rises. Two inputs may raise it: a
//! runtime setting, which the consumer logs at start, and a floor named by a
//! signed object the consumer has verified. Neither lowers it: a value at or
//! below the current floor is ignored, so an old signed statement replayed
//! after a raise, or a setting left at a lower value, changes nothing.
//!
//! A sender seals with the strongest suite it implements that the recipient
//! offers, at or above the floor ([`SealFloor::negotiate`]); when there is
//! none it refuses to seal rather than go below.

use crate::{KemSuite, KemSuiteError};

/// What applying a value to a [`SealFloor`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FloorChange {
    /// The floor rose from `from` to `to`.
    Raised {
        /// The floor before.
        from: KemSuite,
        /// The floor now.
        to: KemSuite,
    },
    /// The value was at or below the floor and was ignored.
    Kept,
}

/// The weakest suite a sender seals with, which only rises.
///
/// No `Default`: a floor is always built from a named suite
/// ([`SealFloor::compiled`]).
///
/// ```compile_fail
/// fn takes_a_default<T: Default>() {}
/// takes_a_default::<warrenguard_suite::SealFloor>();
/// ```
///
/// ```
/// fn takes_a_copy<T: Copy>() {}
/// takes_a_copy::<warrenguard_suite::SealFloor>();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealFloor(KemSuite);

impl SealFloor {
    /// A floor at the compiled value `floor`.
    #[must_use]
    pub const fn compiled(floor: KemSuite) -> Self {
        Self(floor)
    }

    /// The floor now.
    #[must_use]
    pub const fn suite(self) -> KemSuite {
        self.0
    }

    /// Raise the floor to `to`, from a runtime setting; a value at or below
    /// the floor is ignored.
    pub fn raise(&mut self, to: KemSuite) -> FloorChange {
        if to <= self.0 {
            return FloorChange::Kept;
        }
        let from = core::mem::replace(&mut self.0, to);
        FloorChange::Raised { from, to }
    }

    /// Raise the floor to the suite a verified signed object names by its
    /// registry number; a suite at or below the floor is ignored.
    ///
    /// # Errors
    ///
    /// The [`KemSuiteError`] of an id this build does not implement (rule
    /// R18: an unknown suite is refused, never mapped to one). The floor is
    /// unchanged: the recipient's own floor still refuses what this sender
    /// can seal, and the consumer reports the build as outdated.
    pub fn raise_signed(&mut self, suite_id: u16) -> Result<FloorChange, KemSuiteError> {
        let suite = KemSuite::try_from(suite_id)?;
        Ok(self.raise(suite))
    }

    /// The strongest suite both in `implemented` (what this sender can seal
    /// with) and in `offered` (what the recipient published), at or above
    /// the floor; `None` when there is none, and the sender then refuses to
    /// seal.
    #[must_use]
    pub fn negotiate(
        self,
        implemented: impl IntoIterator<Item = KemSuite>,
        offered: impl IntoIterator<Item = KemSuite>,
    ) -> Option<KemSuite> {
        let implemented: Vec<KemSuite> = implemented.into_iter().collect();
        KemSuite::strongest_offered_at_or_above(
            self.0,
            offered
                .into_iter()
                .filter(|suite| implemented.contains(suite)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_picks_the_strongest_common_suite_and_never_goes_below_its_floor() {
        let low = SealFloor::compiled(KemSuite::Dhkem);
        assert_eq!(
            low.negotiate(KemSuite::ALL, KemSuite::ALL),
            Some(KemSuite::XWing768),
            "a floor is a minimum: the strongest common suite wins above it"
        );
        assert_eq!(
            low.negotiate([KemSuite::Dhkem], KemSuite::ALL),
            Some(KemSuite::Dhkem),
            "a suite the sender does not implement is never picked"
        );
        assert_eq!(
            low.negotiate(KemSuite::ALL, [KemSuite::Dhkem]),
            Some(KemSuite::Dhkem),
            "a classical-only recipient is sealed to when the floor allows it"
        );

        let high = SealFloor::compiled(KemSuite::XWing768);
        assert_eq!(
            high.negotiate(KemSuite::ALL, [KemSuite::Dhkem]),
            None,
            "below the floor the sender refuses to seal"
        );
        assert_eq!(
            high.negotiate([KemSuite::Dhkem], KemSuite::ALL),
            None,
            "a build that cannot seal at its floor refuses too"
        );
        assert_eq!(
            high.negotiate(KemSuite::ALL, []),
            None,
            "an empty offer is no suite"
        );
    }

    #[test]
    fn a_signed_floor_raise_is_applied_and_a_signed_floor_drop_is_ignored() {
        let mut floor = SealFloor::compiled(KemSuite::Dhkem);

        assert_eq!(
            floor.raise_signed(KemSuite::XWing768.id()),
            Ok(FloorChange::Raised {
                from: KemSuite::Dhkem,
                to: KemSuite::XWing768
            })
        );
        assert_eq!(floor.suite(), KemSuite::XWing768);

        assert_eq!(
            floor.raise_signed(KemSuite::Dhkem.id()),
            Ok(FloorChange::Kept),
            "a signed statement naming a lower floor, an old one replayed, lowers nothing"
        );
        assert_eq!(floor.suite(), KemSuite::XWing768);
        assert_eq!(
            floor.negotiate(KemSuite::ALL, [KemSuite::Dhkem]),
            None,
            "after the raise a classical-only recipient is refused"
        );
    }

    #[test]
    fn a_signed_floor_naming_a_suite_this_build_lacks_is_refused_and_keeps_the_floor() {
        let mut floor = SealFloor::compiled(KemSuite::XWing768);
        assert_eq!(
            floor.raise_signed(0x0003),
            Err(KemSuiteError::Reserved(0x0003))
        );
        assert_eq!(
            floor.raise_signed(0x7777),
            Err(KemSuiteError::Unknown(0x7777))
        );
        assert_eq!(floor.suite(), KemSuite::XWing768);
    }

    #[test]
    fn a_setting_raises_the_floor_and_never_lowers_it() {
        let mut floor = SealFloor::compiled(KemSuite::XWing768);
        assert_eq!(floor.raise(KemSuite::Dhkem), FloorChange::Kept);
        assert_eq!(floor.raise(KemSuite::XWing768), FloorChange::Kept);
        assert_eq!(floor.suite(), KemSuite::XWing768);
    }
}
