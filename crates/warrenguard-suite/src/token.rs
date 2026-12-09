//! The `TokenSuite` registry: the anonymous-token suites an issuer signs
//! under and a verifier accepts.
//!
//! The id of a suite is the Privacy Pass token type on the wire (RFC 9577
//! section 2.1, RFC 9578 section 2.2): the first two bytes of every challenge
//! and every token, and the `token_type` an issuer publishes beside its keys.
//! A modulus of another size, or a post-quantum blind signature once one is
//! standard, is a new id served beside the old one, never a change to an
//! existing one. A reader takes the modulus size and every length from here.

use thiserror::Error;

use crate::Family;

/// An anonymous-token suite of the registry.
///
/// The registry has no `Default`: a reader never maps an absent token type
/// to a suite (plan rule R18). The first block below holds that absence; the
/// second proves the path it names resolves.
///
/// ```compile_fail
/// fn takes_a_default<T: Default>() {}
/// takes_a_default::<warrenguard_suite::TokenSuite>();
/// ```
///
/// ```
/// fn takes_a_copy<T: Copy>() {}
/// takes_a_copy::<warrenguard_suite::TokenSuite>();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u16)]
pub enum TokenSuite {
    /// `0x0002`, `rsabssa_sha384_pss_deterministic_2048`: the publicly
    /// verifiable Privacy Pass token of RFC 9578 section 6, whose issuance is
    /// RSABSSA-SHA384-PSS-Deterministic of RFC 9474 with a 2048-bit modulus.
    BlindRsa2048 = 0x0002,
}

/// Why a `u16` is not a [`TokenSuite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TokenSuiteError {
    /// The id names a token type this build does not implement and will
    /// never give another meaning.
    #[error("token suite id {0:#06x} is reserved and not implemented")]
    Reserved(u16),
    /// The id is not in the registry.
    #[error("token suite id {0:#06x} is not in the registry")]
    Unknown(u16),
}

/// The token input that precedes the authenticator: `token_type` (2),
/// `nonce` (32), `challenge_digest` (32), `token_key_id` (32), RFC 9578
/// section 2.2. Common to every suite of the registry.
const TOKEN_INPUT_LEN: usize = 2 + 32 + 32 + 32;

impl TokenSuite {
    /// Every implemented suite, in id order.
    pub const ALL: [Self; 1] = [Self::BlindRsa2048];

    /// Ids refused by [`TryFrom<u16>`](TokenSuite::try_from) and never
    /// assigned: `0x0001` is the IANA Privacy Pass type VOPRF(P-384,
    /// SHA-384), a privately verifiable token this engine does not implement.
    pub const RESERVED_IDS: [u16; 1] = [0x0001];

    /// The suite an issuer built on this engine mints under, named by its
    /// role: `warrenguard-token` implements this suite's fixed token layout,
    /// and its parser refuses every other type, so a parsed token is of this
    /// suite. A reader of a token type it is given resolves that type through
    /// [`TryFrom<u16>`](TokenSuite::try_from), never through this constant.
    pub const ISSUED: Self = Self::BlindRsa2048;

    /// The registry id, which is the token type on the wire.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// The stable text id (lowercase with underscores).
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::BlindRsa2048 => "rsabssa_sha384_pss_deterministic_2048",
        }
    }

    /// The primitive families the suite rests on.
    #[must_use]
    pub const fn families(self) -> &'static [Family] {
        match self {
            Self::BlindRsa2048 => &[Family::IntegerFactorization],
        }
    }

    /// Size in bits of the issuer's modulus. A key of another size is not a
    /// key of this suite.
    #[must_use]
    pub const fn modulus_bits(self) -> usize {
        match self {
            Self::BlindRsa2048 => 2048,
        }
    }

    /// Length in bytes of the authenticator, of a blinded request and of a
    /// blind signature: the modulus written big-endian.
    #[must_use]
    pub const fn authenticator_len(self) -> usize {
        self.modulus_bits() / 8
    }

    /// Length in bytes of a whole token: the token input and the
    /// authenticator.
    #[must_use]
    pub const fn token_len(self) -> usize {
        TOKEN_INPUT_LEN + self.authenticator_len()
    }
}

impl From<TokenSuite> for u16 {
    fn from(suite: TokenSuite) -> Self {
        suite.id()
    }
}

impl TryFrom<u16> for TokenSuite {
    type Error = TokenSuiteError;

    fn try_from(id: u16) -> Result<Self, Self::Error> {
        if let Some(suite) = Self::ALL.into_iter().find(|suite| suite.id() == id) {
            Ok(suite)
        } else if Self::RESERVED_IDS.contains(&id) {
            Err(TokenSuiteError::Reserved(id))
        } else {
            Err(TokenSuiteError::Unknown(id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_implemented_suite_round_trips_through_its_id() {
        for suite in TokenSuite::ALL {
            assert_eq!(TokenSuite::try_from(u16::from(suite)), Ok(suite));
        }
    }

    #[test]
    fn the_privately_verifiable_type_is_refused_as_reserved() {
        assert_eq!(
            TokenSuite::try_from(0x0001),
            Err(TokenSuiteError::Reserved(0x0001))
        );
    }

    #[test]
    fn an_id_outside_the_registry_is_refused_as_unknown() {
        for id in [0, 0x0003, 0xffff] {
            assert_eq!(TokenSuite::try_from(id), Err(TokenSuiteError::Unknown(id)));
        }
    }

    #[test]
    fn the_authenticator_is_the_modulus_and_the_token_carries_it_after_its_input() {
        let suite = TokenSuite::BlindRsa2048;
        assert_eq!(suite.authenticator_len() * 8, suite.modulus_bits());
        assert_eq!(suite.token_len(), 98 + suite.authenticator_len());
    }
}
