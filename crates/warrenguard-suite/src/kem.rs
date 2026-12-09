//! The `KemSuite` registry: the suites a client seals a session to an exit
//! with.
//!
//! A recipient offers the suites it holds a key for; a sender seals with the
//! strongest one offered at or above its floor
//! ([`KemSuite::strongest_offered_at_or_above`]). The floor is a minimum, never
//! a preference: a floor below what the recipient offers still seals with the
//! strongest offered suite.
//!
//! Ids order by strength: the registry only ever appends a suite stronger
//! than every one before it, so the derived [`Ord`] (id order) is the strength
//! order. `0x0003` is reserved for ML-KEM-1024 with P-384 and is not
//! constructible until it is implemented.

use thiserror::Error;

use crate::Family;

/// A key-encapsulation suite of the registry, ordered by strength (weakest
/// first).
///
/// The registry has no `Default`: a suite is always chosen by name
/// ([`KemSuite::DEFAULT_FLOOR`] for a client's floor), so a struct deriving
/// `Default` can never fill an absent suite field silently. The first block
/// below holds that absence; the second proves the path it names resolves,
/// so the first fails to compile for the missing `Default` and nothing else.
///
/// ```compile_fail
/// fn takes_a_default<T: Default>() {}
/// takes_a_default::<warrenguard_suite::KemSuite>();
/// ```
///
/// ```
/// fn takes_a_copy<T: Copy>() {}
/// takes_a_copy::<warrenguard_suite::KemSuite>();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
#[repr(u16)]
pub enum KemSuite {
    /// `0x0001`, `hpke_x25519_sha256_chacha20poly1305`: the classical `/v1`
    /// seal, HPKE with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
    /// ChaCha20-Poly1305.
    Dhkem = 0x0001,
    /// `0x0002`, `xwing_sha256_chacha20poly1305`: the post-quantum hybrid
    /// `/v2` seal, X-Wing (X25519 + ML-KEM-768), HKDF-SHA256 over the shared
    /// secret and ChaCha20-Poly1305.
    XWing768 = 0x0002,
}

/// Why a `u16` is not a [`KemSuite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum KemSuiteError {
    /// The id is reserved for a suite this build does not implement.
    #[error("KEM suite id {0:#06x} is reserved and not implemented")]
    Reserved(u16),
    /// The id is not in the registry.
    #[error("KEM suite id {0:#06x} is not in the registry")]
    Unknown(u16),
}

impl KemSuite {
    /// Every implemented suite, weakest first.
    pub const ALL: [Self; 2] = [Self::Dhkem, Self::XWing768];

    /// The strongest implemented suite.
    pub const STRONGEST: Self = Self::XWing768;

    /// The floor a client applies when it configures none, so a default
    /// client never seals classically. Named, never [`Self::STRONGEST`]: the
    /// day a stronger suite enters the registry, a default floor that follows
    /// it would refuse every exit that does not offer that suite yet. The
    /// registry has no `Default` for the same reason: a default is a policy
    /// decision taken here, by name.
    pub const DEFAULT_FLOOR: Self = Self::XWing768;

    /// The suite of the classical seal key the frozen `/v1` and `/v2`
    /// exit descriptors carry on its own. Frozen with those formats: it
    /// names what they hold, never a choice a newer document makes.
    pub const FROZEN_CLASSICAL: Self = Self::Dhkem;

    /// The suite whose key the frozen `/v2` exit descriptor carries in two
    /// fields: its post-quantum half beside the classical key of
    /// [`Self::FROZEN_CLASSICAL`], which is the key's classical half.
    /// Frozen with that format, as [`Self::FROZEN_CLASSICAL`] is.
    pub const FROZEN_HYBRID: Self = Self::XWing768;

    /// Ids held for suites not implemented yet: refused by
    /// [`TryFrom<u16>`](KemSuite::try_from) and never reassigned.
    pub const RESERVED_IDS: [u16; 1] = [0x0003];

    /// The registry id.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// The stable text id (lowercase with underscores), carried by JSON
    /// documents and files, and the label value of any metric that counts by
    /// suite.
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Dhkem => "hpke_x25519_sha256_chacha20poly1305",
            Self::XWing768 => "xwing_sha256_chacha20poly1305",
        }
    }

    /// The primitive families the suite rests on, the post-quantum one first.
    #[must_use]
    pub const fn families(self) -> &'static [Family] {
        match self {
            Self::Dhkem => &[Family::Curve25519],
            Self::XWing768 => &[Family::ModuleLattices, Family::Curve25519],
        }
    }

    /// Length in bytes of a recipient public key of the suite (for X-Wing,
    /// the ML-KEM-768 encapsulation key and the X25519 key together).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Dhkem => 32,
            Self::XWing768 => 1184 + 32,
        }
    }

    /// Length in bytes of the ciphertext that establishes a session (for
    /// X-Wing, the ML-KEM-768 ciphertext and the X25519 encapsulated key
    /// together).
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::Dhkem => 32,
            Self::XWing768 => 1088 + 32,
        }
    }

    /// Length in bytes of the key material a recipient key of the suite is
    /// generated from (plan rule W5): for X-Wing with both halves new, the
    /// draft's 32-byte seed that `expandDecapsulationKey` reads; for the
    /// classical suite, the X25519 scalar itself. A key holder derives it
    /// from its seed under the suite's labels (plan rule R7).
    #[must_use]
    pub const fn key_material_len(self) -> usize {
        match self {
            Self::Dhkem | Self::XWing768 => 32,
        }
    }

    /// The multi-hop frame version byte a session sealed with this suite
    /// carries.
    #[must_use]
    pub const fn frame_version(self) -> u8 {
        match self {
            Self::Dhkem => 0x01,
            Self::XWing768 => 0x02,
        }
    }

    /// The suite a multi-hop frame version byte seals with, `None` for a
    /// version no suite uses.
    #[must_use]
    pub const fn from_frame_version(version: u8) -> Option<Self> {
        match version {
            0x01 => Some(Self::Dhkem),
            0x02 => Some(Self::XWing768),
            _ => None,
        }
    }

    /// The strongest suite in `offered` at or above `floor`, `None` when every
    /// offered suite is below it (the sender must refuse to seal rather than
    /// fall below its floor).
    #[must_use]
    pub fn strongest_offered_at_or_above(
        floor: Self,
        offered: impl IntoIterator<Item = Self>,
    ) -> Option<Self> {
        offered.into_iter().filter(|suite| *suite >= floor).max()
    }
}

impl From<KemSuite> for u16 {
    fn from(suite: KemSuite) -> Self {
        suite.id()
    }
}

impl TryFrom<u16> for KemSuite {
    type Error = KemSuiteError;

    fn try_from(id: u16) -> Result<Self, Self::Error> {
        match id {
            0x0001 => Ok(Self::Dhkem),
            0x0002 => Ok(Self::XWing768),
            id if Self::RESERVED_IDS.contains(&id) => Err(KemSuiteError::Reserved(id)),
            id => Err(KemSuiteError::Unknown(id)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_implemented_suite_round_trips_through_its_id() {
        for suite in KemSuite::ALL {
            assert_eq!(KemSuite::try_from(u16::from(suite)), Ok(suite));
        }
    }

    #[test]
    fn a_reserved_id_is_refused_as_reserved() {
        assert_eq!(
            KemSuite::try_from(0x0003),
            Err(KemSuiteError::Reserved(0x0003))
        );
    }

    #[test]
    fn an_id_outside_the_registry_is_refused_as_unknown() {
        assert_eq!(KemSuite::try_from(0), Err(KemSuiteError::Unknown(0)));
        assert_eq!(
            KemSuite::try_from(0xffff),
            Err(KemSuiteError::Unknown(0xffff))
        );
    }

    #[test]
    fn suites_order_by_strength() {
        assert!(KemSuite::Dhkem < KemSuite::XWing768);
        assert_eq!(KemSuite::ALL.iter().max(), Some(&KemSuite::STRONGEST));
    }

    #[test]
    fn the_default_floor_is_the_post_quantum_hybrid() {
        assert_eq!(KemSuite::DEFAULT_FLOOR, KemSuite::XWing768);
    }

    #[test]
    fn frame_versions_map_back_to_their_suite() {
        for suite in KemSuite::ALL {
            assert_eq!(
                KemSuite::from_frame_version(suite.frame_version()),
                Some(suite)
            );
        }
        assert_eq!(KemSuite::from_frame_version(0x03), None);
    }

    #[test]
    fn a_derived_key_of_each_suite_takes_the_material_its_key_generation_reads() {
        // Plan rule W5: an X-Wing key with both halves new is generated from
        // 32 bytes by the draft's expandDecapsulationKey; an X25519 key is
        // its own 32-byte scalar.
        assert_eq!(KemSuite::XWing768.key_material_len(), 32);
        assert_eq!(KemSuite::Dhkem.key_material_len(), 32);
    }

    #[test]
    fn a_sender_seals_with_the_strongest_offered_suite_even_above_its_floor() {
        assert_eq!(
            KemSuite::strongest_offered_at_or_above(KemSuite::Dhkem, KemSuite::ALL),
            Some(KemSuite::XWing768)
        );
    }

    #[test]
    fn a_sender_falls_to_a_weaker_suite_only_when_its_floor_allows_it() {
        let classical_only = [KemSuite::Dhkem];
        assert_eq!(
            KemSuite::strongest_offered_at_or_above(KemSuite::Dhkem, classical_only),
            Some(KemSuite::Dhkem)
        );
        assert_eq!(
            KemSuite::strongest_offered_at_or_above(KemSuite::XWing768, classical_only),
            None
        );
    }
}
