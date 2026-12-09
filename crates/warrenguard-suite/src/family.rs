//! The primitive families a suite rests on: the hardness assumptions a
//! break would take out together. A policy that wants two independent
//! assumptions asks for two families, or for one family of each class,
//! whatever the suites that carry them.

/// A primitive family, named by its stable text id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Family {
    /// Elliptic-curve discrete logarithm on Curve25519 (X25519, Ed25519).
    Curve25519,
    /// Module lattices (ML-KEM, ML-DSA).
    ModuleLattices,
    /// Elliptic-curve discrete logarithm on NIST P-384 (ECDSA P-384).
    P384,
    /// Hash functions alone (SLH-DSA).
    HashFunctions,
    /// Integer factorization (RSA, the blind signature of the anonymous
    /// tokens).
    IntegerFactorization,
    /// A fictitious post-quantum family of the agility drill (plan rule
    /// R10), in test builds only: no security claim.
    #[cfg(feature = "agility-drill")]
    DrillPostQuantum,
    /// A fictitious classical family of the agility drill, in test builds
    /// only.
    #[cfg(feature = "agility-drill")]
    DrillClassical,
}

/// Whether a family is expected to survive a quantum computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FamilyClass {
    /// Broken by a quantum computer large enough (Shor).
    Classical,
    /// Designed to resist one.
    PostQuantum,
}

impl Family {
    /// Every family this build knows.
    pub const ALL: [Self; 5] = [
        Self::Curve25519,
        Self::ModuleLattices,
        Self::P384,
        Self::HashFunctions,
        Self::IntegerFactorization,
    ];

    /// The stable text id.
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Curve25519 => "curve25519",
            Self::ModuleLattices => "module_lattices",
            Self::P384 => "p384",
            Self::HashFunctions => "hash_functions",
            Self::IntegerFactorization => "integer_factorization",
            #[cfg(feature = "agility-drill")]
            Self::DrillPostQuantum => "drill_post_quantum",
            #[cfg(feature = "agility-drill")]
            Self::DrillClassical => "drill_classical",
        }
    }

    /// The family a text id names, `None` for one this build does not know.
    #[must_use]
    pub fn from_text_id(text_id: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .chain(Self::DRILL)
            .find(|family| family.text_id() == text_id)
    }

    #[cfg(feature = "agility-drill")]
    const DRILL: [Self; 2] = [Self::DrillPostQuantum, Self::DrillClassical];
    #[cfg(not(feature = "agility-drill"))]
    const DRILL: [Self; 0] = [];

    /// The class of the family.
    #[must_use]
    pub const fn class(self) -> FamilyClass {
        match self {
            Self::Curve25519 | Self::P384 | Self::IntegerFactorization => FamilyClass::Classical,
            Self::ModuleLattices | Self::HashFunctions => FamilyClass::PostQuantum,
            #[cfg(feature = "agility-drill")]
            Self::DrillClassical => FamilyClass::Classical,
            #[cfg(feature = "agility-drill")]
            Self::DrillPostQuantum => FamilyClass::PostQuantum,
        }
    }
}

impl FamilyClass {
    /// The stable text id.
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::PostQuantum => "post_quantum",
        }
    }

    /// The class a text id names, `None` for one this build does not know.
    #[must_use]
    pub fn from_text_id(text_id: &str) -> Option<Self> {
        [Self::Classical, Self::PostQuantum]
            .into_iter()
            .find(|class| class.text_id() == text_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_family_round_trips_through_its_text_id() {
        for family in Family::ALL {
            assert_eq!(Family::from_text_id(family.text_id()), Some(family));
        }
        assert_eq!(Family::from_text_id("p256"), None);
        assert_eq!(Family::from_text_id(""), None);
    }

    #[test]
    fn every_class_round_trips_through_its_text_id() {
        for class in [FamilyClass::Classical, FamilyClass::PostQuantum] {
            assert_eq!(FamilyClass::from_text_id(class.text_id()), Some(class));
        }
        assert_eq!(FamilyClass::from_text_id("quantum"), None);
    }

    #[test]
    fn the_curves_are_classical_and_lattices_and_hashes_are_not() {
        assert_eq!(Family::Curve25519.class(), FamilyClass::Classical);
        assert_eq!(Family::P384.class(), FamilyClass::Classical);
        assert_eq!(Family::IntegerFactorization.class(), FamilyClass::Classical);
        assert_eq!(Family::ModuleLattices.class(), FamilyClass::PostQuantum);
        assert_eq!(Family::HashFunctions.class(), FamilyClass::PostQuantum);
    }
}
