//! The `SigAlg` registry: the signature suites a signed object may carry.
//!
//! A signed object carries a signature set (plan rule R3) whose entries each
//! name their suite by the id here, and a verifier's policy row
//! ([`crate::PolicyRow`]) says which suites it accepts and which families a
//! valid object must be covered by. Unlike [`crate::KemSuite`], ids do not
//! order by strength: what an object needs is a policy decision stated in
//! families, never a comparison of ids.
//!
//! The two composites are RFC 10073 (Composite ML-DSA, Standards Track,
//! November 2026), section 6, called with an empty context string (plan rule
//! R4): a single key and a single signature whose two halves must both
//! verify. Their public key and maximum signature lengths are RFC 10073
//! Appendix A, Table 6. SLH-DSA is FIPS 205, pure mode, empty context.

use thiserror::Error;

use crate::Family;

/// A signature suite of the registry.
///
/// The registry has no `Default`: a reader never maps an absent or empty
/// suite field to a suite (plan rule R18), so a struct deriving `Default`
/// can never fill a suite field silently. The first block below holds that
/// absence; the second proves the path it names resolves.
///
/// ```compile_fail
/// fn takes_a_default<T: Default>() {}
/// takes_a_default::<warrenguard_suite::SigAlg>();
/// ```
///
/// ```
/// fn takes_a_copy<T: Copy>() {}
/// takes_a_copy::<warrenguard_suite::SigAlg>();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u16)]
pub enum SigAlg {
    /// `0x0001`, `ed25519_legacy`: Ed25519 as Warren's frozen formats verify
    /// it (`verify_strict` of ed25519-dalek 2.2: canonical `s`, small-order
    /// `A` and `R` refused, the cofactorless equation). Legal only under the
    /// frozen formats' own policy.
    Ed25519Legacy = 0x0001,
    /// `0x0002`, `mldsa65_ed25519_sha512`: RFC 10073 `id-MLDSA65-Ed25519-SHA512`.
    /// Its Ed25519 half follows the strict rule: canonical `s`, `A` and `R`
    /// re-encode to the bytes received and are not of small order, and the
    /// cofactored equation of RFC 8032 section 5.1.7.
    MlDsa65Ed25519 = 0x0002,
    /// `0x0003`, `mldsa87_ecdsa_p384_sha512`: RFC 10073
    /// `id-MLDSA87-ECDSA-P384-SHA512`, its ECDSA half `ecdsa-with-SHA384` on
    /// secp384r1, DER encoded.
    MlDsa87EcdsaP384 = 0x0003,
    /// `0x0004`, `slh_dsa_sha2_256s`: SLH-DSA-SHA2-256s, FIPS 205.
    SlhDsaSha2_256s = 0x0004,
    /// `0x0005`, `slh_dsa_sha2_192s`: SLH-DSA-SHA2-192s, FIPS 205.
    SlhDsaSha2_192s = 0x0005,
    /// `0xff01`, `agility_drill`: the fictitious suite of the agility drill
    /// (plan rule R10), in test builds only. Built from a hash with no
    /// security claim, with sizes no real suite has, so a format that
    /// carries it proves it reads every length from the registry.
    #[cfg(feature = "agility-drill")]
    AgilityDrill = 0xff01,
}

/// Why a value names no [`SigAlg`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SigAlgError {
    /// The id is not in the registry.
    #[error("signature suite id {0:#06x} is not in the registry")]
    Unknown(u16),
    /// The text id is not in the registry.
    #[error("signature suite text id is not in the registry")]
    UnknownTextId,
    /// The suite field is empty: a reader takes no suite by default.
    #[error("signature suite field is empty")]
    Empty,
}

impl SigAlg {
    /// Every suite of the registry, in id order.
    pub const ALL: [Self; 5] = [
        Self::Ed25519Legacy,
        Self::MlDsa65Ed25519,
        Self::MlDsa87EcdsaP384,
        Self::SlhDsaSha2_256s,
        Self::SlhDsaSha2_192s,
    ];

    #[cfg(feature = "agility-drill")]
    const DRILL: [Self; 1] = [Self::AgilityDrill];
    #[cfg(not(feature = "agility-drill"))]
    const DRILL: [Self; 0] = [];

    /// Every suite this build can read: the registry, and the drill suite in
    /// a build of the agility drill.
    pub fn readable() -> impl Iterator<Item = Self> {
        Self::ALL.into_iter().chain(Self::DRILL)
    }

    /// The suite of the trust anchors and signers born from a random seed
    /// (plan section 4.2, decision D14).
    pub const ANCHOR: Self = Self::MlDsa87EcdsaP384;

    /// The suite of keys derived from a wallet phrase and of node identities
    /// (plan section 4.2).
    pub const WALLET: Self = Self::MlDsa65Ed25519;

    /// The rule of the frozen formats that carry no suite id. A trust list
    /// that pins such a format's keys beside newer ones names them by this
    /// role, so its reader tells the two apart without naming an algorithm.
    pub const FROZEN_FORMATS: Self = Self::Ed25519Legacy;

    /// The hash-based key of an operator-held anchor, kept on a seed of its
    /// own, that signs successions only (plan section 4.2).
    pub const OPERATOR_HASH_ANCHOR: Self = Self::SlhDsaSha2_256s;

    /// The hash-based key an account derives from its phrase, that signs the
    /// succession of its composite key only (plan section 4.3).
    pub const ACCOUNT_HASH_ANCHOR: Self = Self::SlhDsaSha2_192s;

    /// The registry id.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// The stable text id (lowercase with underscores) a JSON document or a
    /// file carries.
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Ed25519Legacy => "ed25519_legacy",
            Self::MlDsa65Ed25519 => "mldsa65_ed25519_sha512",
            Self::MlDsa87EcdsaP384 => "mldsa87_ecdsa_p384_sha512",
            Self::SlhDsaSha2_256s => "slh_dsa_sha2_256s",
            Self::SlhDsaSha2_192s => "slh_dsa_sha2_192s",
            #[cfg(feature = "agility-drill")]
            Self::AgilityDrill => "agility_drill",
        }
    }

    /// The suite a text id names.
    ///
    /// # Errors
    ///
    /// [`SigAlgError::Empty`] for an empty field, [`SigAlgError::UnknownTextId`]
    /// for a text id this build does not know (which a signature set ignores).
    pub fn from_text_id(text_id: &str) -> Result<Self, SigAlgError> {
        if text_id.is_empty() {
            return Err(SigAlgError::Empty);
        }
        Self::readable()
            .find(|alg| alg.text_id() == text_id)
            .ok_or(SigAlgError::UnknownTextId)
    }

    /// The primitive families the suite rests on, the post-quantum one first.
    #[must_use]
    pub const fn families(self) -> &'static [Family] {
        match self {
            Self::Ed25519Legacy => &[Family::Curve25519],
            Self::MlDsa65Ed25519 => &[Family::ModuleLattices, Family::Curve25519],
            Self::MlDsa87EcdsaP384 => &[Family::ModuleLattices, Family::P384],
            Self::SlhDsaSha2_256s | Self::SlhDsaSha2_192s => &[Family::HashFunctions],
            #[cfg(feature = "agility-drill")]
            Self::AgilityDrill => &[Family::DrillPostQuantum, Family::DrillClassical],
        }
    }

    /// Length in bytes of a public key (for a composite, the ML-DSA key then
    /// the traditional key: 32 bytes of Ed25519, or 97 bytes of uncompressed
    /// SEC 1 P-384).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519Legacy => 32,
            Self::MlDsa65Ed25519 => 1952 + 32,
            Self::MlDsa87EcdsaP384 => 2592 + 97,
            Self::SlhDsaSha2_256s => 64,
            Self::SlhDsaSha2_192s => 48,
            #[cfg(feature = "agility-drill")]
            Self::AgilityDrill => 4099,
        }
    }

    /// Maximum length in bytes of a signature, exact when
    /// [`Self::fixed_signature_len`] holds (the ECDSA half of a composite is
    /// a DER `Ecdsa-Sig-Value` of 8 to 104 bytes).
    #[must_use]
    pub const fn max_signature_len(self) -> usize {
        match self {
            Self::Ed25519Legacy => 64,
            Self::MlDsa65Ed25519 => 3309 + 64,
            Self::MlDsa87EcdsaP384 => 4627 + 104,
            Self::SlhDsaSha2_256s => 29792,
            Self::SlhDsaSha2_192s => 16224,
            #[cfg(feature = "agility-drill")]
            Self::AgilityDrill => 7001,
        }
    }

    /// Whether every signature of the suite has exactly
    /// [`Self::max_signature_len`] bytes.
    #[must_use]
    pub const fn fixed_signature_len(self) -> bool {
        !matches!(self, Self::MlDsa87EcdsaP384)
    }

    /// Length in bytes of the key material the labelled seed derivation
    /// draws for the suite (plan rule R7 and section 4.3, rule W5): a
    /// composite takes the 32-byte ML-DSA seed then its traditional part (the
    /// 32-byte Ed25519 seed, or the 56 bytes the P-384 scalar comes from);
    /// SLH-DSA takes `SK.seed`, `SK.prf`, `PK.seed` of `n` bytes each.
    #[must_use]
    pub const fn key_material_len(self) -> usize {
        match self {
            Self::Ed25519Legacy => 32,
            Self::MlDsa65Ed25519 => 32 + 32,
            Self::MlDsa87EcdsaP384 => 32 + 56,
            Self::SlhDsaSha2_256s => 3 * 32,
            Self::SlhDsaSha2_192s => 3 * 24,
            #[cfg(feature = "agility-drill")]
            Self::AgilityDrill => 32,
        }
    }

    /// The RFC 10073 signature label of a composite, `None` for a suite that
    /// is not one.
    #[must_use]
    pub const fn composite_label(self) -> Option<&'static str> {
        match self {
            Self::MlDsa65Ed25519 => Some("COMPSIG-MLDSA65-Ed25519-SHA512"),
            Self::MlDsa87EcdsaP384 => Some("COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
            Self::Ed25519Legacy | Self::SlhDsaSha2_256s | Self::SlhDsaSha2_192s => None,
            #[cfg(feature = "agility-drill")]
            Self::AgilityDrill => None,
        }
    }
}

impl From<SigAlg> for u16 {
    fn from(alg: SigAlg) -> Self {
        alg.id()
    }
}

impl TryFrom<u16> for SigAlg {
    type Error = SigAlgError;

    fn try_from(id: u16) -> Result<Self, Self::Error> {
        Self::readable()
            .find(|alg| alg.id() == id)
            .ok_or(SigAlgError::Unknown(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_suite_round_trips_through_its_id_and_its_text_id() {
        for alg in SigAlg::ALL {
            assert_eq!(SigAlg::try_from(u16::from(alg)), Ok(alg));
            assert_eq!(SigAlg::from_text_id(alg.text_id()), Ok(alg));
        }
    }

    #[test]
    fn an_empty_text_id_is_refused_as_empty_and_never_mapped_to_a_suite() {
        assert_eq!(SigAlg::from_text_id(""), Err(SigAlgError::Empty));
        assert_eq!(
            SigAlg::from_text_id("ed25519"),
            Err(SigAlgError::UnknownTextId)
        );
    }

    #[test]
    fn the_role_constants_name_the_suites_of_the_plan() {
        assert_eq!(SigAlg::ANCHOR.text_id(), "mldsa87_ecdsa_p384_sha512");
        assert_eq!(SigAlg::WALLET.text_id(), "mldsa65_ed25519_sha512");
        assert_eq!(
            SigAlg::OPERATOR_HASH_ANCHOR.families(),
            &[Family::HashFunctions]
        );
        assert_eq!(SigAlg::ACCOUNT_HASH_ANCHOR.public_key_len(), 48);
    }

    #[test]
    fn the_frozen_formats_role_is_the_legacy_rule_alone() {
        assert_eq!(SigAlg::FROZEN_FORMATS.text_id(), "ed25519_legacy");
        assert_eq!(SigAlg::FROZEN_FORMATS.families(), &[Family::Curve25519]);
    }
}
