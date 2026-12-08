//! The `SigPolicy` registry and the policy rows a verifier holds (plan rule
//! R14): policy is data, stated in families.
//!
//! A policy is a list of clauses. A clause is met by one valid signature
//! whose suite, counted only for its families still in service, meets every
//! requirement of the clause; a policy is met when every clause is. A
//! requirement names a family or a class of families, never a suite, so a new
//! suite meets an existing policy the day it enters the registry.
//!
//! A row is what a verifier applies for one role: the policy, the suites a
//! new key may be registered under (offered), the suites a signature counts
//! under (accepted, always containing the offered ones), and the families
//! retired. Policy `0x0001` exists only for the frozen formats and has an
//! entry point of its own ([`PolicyRow::frozen_legacy`]): no decoded value
//! can produce it.

use thiserror::Error;

use crate::{Family, FamilyClass, SigAlg};

/// A signature policy of the registry.
///
/// No `Default`, for the reason [`SigAlg`] has none.
///
/// ```compile_fail
/// fn takes_a_default<T: Default>() {}
/// takes_a_default::<warrenguard_suite::SigPolicy>();
/// ```
///
/// ```
/// fn takes_a_copy<T: Copy>() {}
/// takes_a_copy::<warrenguard_suite::SigPolicy>();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u16)]
pub enum SigPolicy {
    /// `0x0001`, `curve25519_legacy`: the Curve25519 family alone. Legal only
    /// inside the frozen formats.
    Curve25519Legacy = 0x0001,
    /// `0x0002`, `hybrid`: one post-quantum family and one classical family,
    /// covered by one accepted suite.
    Hybrid = 0x0002,
    /// `0x0003`, `hybrid_with_hash_anchor`: policy `0x0002` and the
    /// hash-function family, for every succession statement of a key holder
    /// that has a hash-based anchor key.
    HybridWithHashAnchor = 0x0003,
}

/// What one signature of a clause must cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Requirement {
    /// This family.
    Family(Family),
    /// Any family of this class.
    Class(FamilyClass),
}

/// Why a value names no policy, or a row cannot be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// The id is not in the registry.
    #[error("signature policy id {0:#06x} is not in the registry")]
    Unknown(u16),
    /// The text id is not in the registry.
    #[error("signature policy text id is not in the registry")]
    UnknownTextId,
    /// A policy, suite or family field is empty: a reader takes no default.
    #[error("a policy row field is empty")]
    Empty,
    /// The legacy policy outside the frozen formats' own entry point.
    #[error("the legacy signature policy is legal only inside the frozen formats")]
    LegacyOutsideFrozenFormat,
    /// A row offers a suite it does not accept.
    #[error("a policy row offers a suite it does not accept")]
    OfferedNotAccepted(SigAlg),
}

const HYBRID: &[Requirement] = &[
    Requirement::Class(FamilyClass::PostQuantum),
    Requirement::Class(FamilyClass::Classical),
];

impl SigPolicy {
    /// Every policy of the registry, in id order.
    pub const ALL: [Self; 3] = [
        Self::Curve25519Legacy,
        Self::Hybrid,
        Self::HybridWithHashAnchor,
    ];

    /// The registry id.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// The stable text id.
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Curve25519Legacy => "curve25519_legacy",
            Self::Hybrid => "hybrid",
            Self::HybridWithHashAnchor => "hybrid_with_hash_anchor",
        }
    }

    /// The policy a text id names.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Empty`] for an empty field, [`PolicyError::UnknownTextId`]
    /// otherwise.
    pub fn from_text_id(text_id: &str) -> Result<Self, PolicyError> {
        if text_id.is_empty() {
            return Err(PolicyError::Empty);
        }
        Self::ALL
            .into_iter()
            .find(|policy| policy.text_id() == text_id)
            .ok_or(PolicyError::UnknownTextId)
    }

    /// The clauses of the policy, in the order a refusal reports them.
    #[must_use]
    pub const fn clauses(self) -> &'static [&'static [Requirement]] {
        match self {
            Self::Curve25519Legacy => &[&[Requirement::Family(Family::Curve25519)]],
            Self::Hybrid => &[HYBRID],
            Self::HybridWithHashAnchor => &[HYBRID, &[Requirement::Family(Family::HashFunctions)]],
        }
    }
}

impl TryFrom<u16> for SigPolicy {
    type Error = PolicyError;

    fn try_from(id: u16) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|policy| policy.id() == id)
            .ok_or(PolicyError::Unknown(id))
    }
}

impl Requirement {
    /// Whether a signature counted for `families` meets the requirement.
    #[must_use]
    pub fn met_by(self, families: &[Family]) -> bool {
        match self {
            Self::Family(family) => families.contains(&family),
            Self::Class(class) => families.iter().any(|family| family.class() == class),
        }
    }

    /// The text form, `family:<id>` or `class:<id>`.
    #[must_use]
    pub fn text(self) -> String {
        match self {
            Self::Family(family) => format!("family:{}", family.text_id()),
            Self::Class(class) => format!("class:{}", class.text_id()),
        }
    }
}

/// The policy row a verifier applies for one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRow {
    policy: SigPolicy,
    offered: Vec<SigAlg>,
    accepted: Vec<SigAlg>,
    retired: Vec<Family>,
}

/// A runtime setting that narrows a compiled row at start. It can only take
/// away: a suite it lists that the row does not is not added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Narrowing {
    /// Keep only these accepted suites (`None` keeps the row's list).
    pub accepted: Option<Vec<SigAlg>>,
    /// Keep only these offered suites (`None` keeps the row's list).
    pub offered: Option<Vec<SigAlg>>,
    /// Families to retire on top of the row's.
    pub retired: Vec<Family>,
}

impl PolicyRow {
    /// A row for a format that is not frozen.
    ///
    /// # Errors
    ///
    /// [`PolicyError::LegacyOutsideFrozenFormat`] for policy `0x0001`,
    /// [`PolicyError::OfferedNotAccepted`] when `offered` holds a suite
    /// `accepted` does not.
    pub fn new(
        policy: SigPolicy,
        offered: Vec<SigAlg>,
        accepted: Vec<SigAlg>,
        retired: Vec<Family>,
    ) -> Result<Self, PolicyError> {
        if policy == SigPolicy::Curve25519Legacy {
            return Err(PolicyError::LegacyOutsideFrozenFormat);
        }
        if let Some(alg) = offered.iter().find(|alg| !accepted.contains(alg)) {
            return Err(PolicyError::OfferedNotAccepted(*alg));
        }
        Ok(Self {
            policy,
            offered,
            accepted,
            retired,
        })
    }

    /// The row of a frozen format that carries no suite id, named by the
    /// calling code: policy `0x0001`, offering nothing new.
    #[must_use]
    pub fn frozen_legacy(accepted: Vec<SigAlg>) -> Self {
        Self {
            policy: SigPolicy::Curve25519Legacy,
            offered: Vec::new(),
            accepted,
            retired: Vec::new(),
        }
    }

    /// A row read from data: text ids as an anchor table or a signed policy
    /// document carries them. A suite or family this build does not know is
    /// skipped (it cannot verify it, nor hold a key of it); an empty field is
    /// refused.
    ///
    /// # Errors
    ///
    /// As [`SigPolicy::from_text_id`] and [`Self::new`], and
    /// [`PolicyError::Empty`] for an empty suite or family text id.
    pub fn from_text_ids(
        policy: &str,
        offered: &[&str],
        accepted: &[&str],
        retired: &[&str],
    ) -> Result<Self, PolicyError> {
        let policy = SigPolicy::from_text_id(policy)?;
        let suites = |ids: &[&str]| -> Result<Vec<SigAlg>, PolicyError> {
            let mut out = Vec::new();
            for id in ids {
                match SigAlg::from_text_id(id) {
                    Ok(alg) => out.push(alg),
                    Err(crate::SigAlgError::Empty) => return Err(PolicyError::Empty),
                    Err(_) => {}
                }
            }
            Ok(out)
        };
        let mut families = Vec::new();
        for id in retired {
            if id.is_empty() {
                return Err(PolicyError::Empty);
            }
            families.extend(Family::from_text_id(id));
        }
        Self::new(policy, suites(offered)?, suites(accepted)?, families)
    }

    /// The row with a runtime setting applied: the lists intersected, the
    /// retired families joined. The result never accepts or offers a suite
    /// this row does not.
    #[must_use]
    pub fn narrowed(&self, narrowing: &Narrowing) -> Self {
        let keep = |own: &[SigAlg], only: &Option<Vec<SigAlg>>| -> Vec<SigAlg> {
            own.iter()
                .copied()
                .filter(|alg| only.as_ref().is_none_or(|only| only.contains(alg)))
                .collect()
        };
        let accepted = keep(&self.accepted, &narrowing.accepted);
        let offered = keep(&self.offered, &narrowing.offered)
            .into_iter()
            .filter(|alg| accepted.contains(alg))
            .collect();
        let mut retired = self.retired.clone();
        retired.extend(
            narrowing
                .retired
                .iter()
                .filter(|family| !self.retired.contains(family)),
        );
        Self {
            policy: self.policy,
            offered,
            accepted,
            retired,
        }
    }

    /// The policy of the row.
    #[must_use]
    pub const fn policy(&self) -> SigPolicy {
        self.policy
    }

    /// Whether a new key may be registered or published under `alg`.
    #[must_use]
    pub fn offers(&self, alg: SigAlg) -> bool {
        self.offered.contains(&alg)
    }

    /// Whether a signature of `alg` counts at all.
    #[must_use]
    pub fn accepts(&self, alg: SigAlg) -> bool {
        self.accepted.contains(&alg)
    }

    /// Whether `family` is retired.
    #[must_use]
    pub fn retires(&self, family: Family) -> bool {
        self.retired.contains(&family)
    }

    /// The families a valid signature of `alg` counts for: its own minus the
    /// retired ones.
    #[must_use]
    pub fn families_in_service(&self, alg: SigAlg) -> Vec<Family> {
        alg.families()
            .iter()
            .copied()
            .filter(|family| !self.retires(*family))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hybrid_row() -> PolicyRow {
        PolicyRow::new(
            SigPolicy::Hybrid,
            vec![SigAlg::MlDsa87EcdsaP384],
            vec![SigAlg::MlDsa65Ed25519, SigAlg::MlDsa87EcdsaP384],
            vec![],
        )
        .expect("a valid row")
    }

    #[test]
    fn every_policy_round_trips_through_its_id_and_its_text_id() {
        for policy in SigPolicy::ALL {
            assert_eq!(SigPolicy::try_from(policy.id()), Ok(policy));
            assert_eq!(SigPolicy::from_text_id(policy.text_id()), Ok(policy));
        }
        assert_eq!(SigPolicy::try_from(4), Err(PolicyError::Unknown(4)));
        assert_eq!(SigPolicy::from_text_id(""), Err(PolicyError::Empty));
    }

    #[test]
    fn rejects_policy_0001_in_a_v3_context() {
        assert_eq!(
            PolicyRow::new(
                SigPolicy::Curve25519Legacy,
                vec![],
                vec![SigAlg::Ed25519Legacy],
                vec![]
            ),
            Err(PolicyError::LegacyOutsideFrozenFormat)
        );
        assert_eq!(
            PolicyRow::from_text_ids("curve25519_legacy", &[], &["ed25519_legacy"], &[]),
            Err(PolicyError::LegacyOutsideFrozenFormat)
        );
    }

    #[test]
    fn a_row_never_offers_a_suite_it_does_not_accept() {
        assert_eq!(
            PolicyRow::new(
                SigPolicy::Hybrid,
                vec![SigAlg::MlDsa87EcdsaP384],
                vec![SigAlg::MlDsa65Ed25519],
                vec![]
            ),
            Err(PolicyError::OfferedNotAccepted(SigAlg::MlDsa87EcdsaP384))
        );
    }

    #[test]
    fn a_row_read_from_data_skips_unknown_suites_and_refuses_empty_fields() {
        let row = PolicyRow::from_text_ids(
            "hybrid",
            &["mldsa87_ecdsa_p384_sha512"],
            &["mldsa87_ecdsa_p384_sha512", "falcon_1024"],
            &["some_future_family"],
        )
        .expect("a row");
        assert!(row.accepts(SigAlg::MlDsa87EcdsaP384));
        assert!(!row.accepts(SigAlg::MlDsa65Ed25519));
        assert_eq!(
            PolicyRow::from_text_ids("hybrid", &[], &[""], &[]),
            Err(PolicyError::Empty)
        );
        assert_eq!(
            PolicyRow::from_text_ids("hybrid", &[], &[], &[""]),
            Err(PolicyError::Empty)
        );
        assert_eq!(
            PolicyRow::from_text_ids("", &[], &[], &[]),
            Err(PolicyError::Empty)
        );
    }

    #[test]
    fn a_runtime_setting_narrows_the_compiled_lists_and_never_widens_them() {
        let row = hybrid_row();
        let narrowed = row.narrowed(&Narrowing {
            accepted: Some(vec![SigAlg::MlDsa87EcdsaP384, SigAlg::Ed25519Legacy]),
            offered: Some(vec![SigAlg::MlDsa65Ed25519, SigAlg::MlDsa87EcdsaP384]),
            retired: vec![Family::Curve25519],
        });
        assert!(narrowed.accepts(SigAlg::MlDsa87EcdsaP384));
        assert!(!narrowed.accepts(SigAlg::MlDsa65Ed25519));
        assert!(!narrowed.accepts(SigAlg::Ed25519Legacy));
        assert!(narrowed.offers(SigAlg::MlDsa87EcdsaP384));
        assert!(!narrowed.offers(SigAlg::MlDsa65Ed25519));
        assert!(narrowed.retires(Family::Curve25519));
        assert_eq!(narrowed.policy(), row.policy());
    }

    #[test]
    fn narrowing_away_an_accepted_suite_also_stops_offering_it() {
        let narrowed = hybrid_row().narrowed(&Narrowing {
            accepted: Some(vec![SigAlg::MlDsa65Ed25519]),
            ..Narrowing::default()
        });
        assert!(!narrowed.offers(SigAlg::MlDsa87EcdsaP384));
    }

    #[test]
    fn a_suite_counts_only_for_its_families_still_in_service() {
        let row = hybrid_row().narrowed(&Narrowing {
            retired: vec![Family::ModuleLattices],
            ..Narrowing::default()
        });
        assert_eq!(
            row.families_in_service(SigAlg::MlDsa87EcdsaP384),
            vec![Family::P384]
        );
        assert!(
            !Requirement::Class(FamilyClass::PostQuantum)
                .met_by(&row.families_in_service(SigAlg::MlDsa87EcdsaP384))
        );
    }

    #[test]
    fn requirements_read_as_their_text_form() {
        assert_eq!(
            Requirement::Family(Family::HashFunctions).text(),
            "family:hash_functions"
        );
        assert_eq!(
            Requirement::Class(FamilyClass::PostQuantum).text(),
            "class:post_quantum"
        );
    }
}
