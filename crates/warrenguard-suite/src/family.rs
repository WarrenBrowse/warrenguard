//! The primitive families a suite rests on: the hardness assumptions a
//! break would take out together. A policy that wants two independent
//! assumptions asks for two families, whatever the suites that carry them.

/// A primitive family, named by its stable text id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Family {
    /// Elliptic-curve discrete logarithm on Curve25519 (X25519, Ed25519).
    Curve25519,
    /// Module lattices (ML-KEM, ML-DSA).
    ModuleLattices,
}

impl Family {
    /// The stable text id.
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Curve25519 => "curve25519",
            Self::ModuleLattices => "module_lattices",
        }
    }

    /// The family a text id names, `None` for one this build does not know.
    #[must_use]
    pub fn from_text_id(text_id: &str) -> Option<Self> {
        match text_id {
            "curve25519" => Some(Self::Curve25519),
            "module_lattices" => Some(Self::ModuleLattices),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_family_round_trips_through_its_text_id() {
        for family in [Family::Curve25519, Family::ModuleLattices] {
            assert_eq!(Family::from_text_id(family.text_id()), Some(family));
        }
        assert_eq!(Family::from_text_id("p384"), None);
    }
}
