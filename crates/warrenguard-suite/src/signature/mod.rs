//! The signature suites of the registry, by role.
//!
//! A consumer names a key by its role ([`SigAlg::ANCHOR`], [`SigAlg::WALLET`],
//! the two hash-based anchors) and never by an algorithm: it derives a
//! [`SigningKey`] from a holder seed, signs a body into a [`SignatureSet`],
//! verifies a set against a [`TrustAnchor`] and a [`crate::PolicyRow`], and
//! moves an anchor along its [`SignedSuccession`] chain. The algorithms stay
//! behind the backend traits of [`backend`].
//!
//! Nothing here belongs on a per-packet path: every operation is one
//! signature per document, statement or session, and a datapath crate does
//! not enable the `signatures` feature.
//!
//! [`SigAlg::ANCHOR`]: crate::SigAlg::ANCHOR
//! [`SigAlg::WALLET`]: crate::SigAlg::WALLET

pub mod backend;
mod composite;
#[cfg(feature = "agility-drill")]
mod drill;
mod ecdsa_p384;
mod ed25519;
pub mod keys;
pub mod set;
pub mod succession;

pub use keys::{
    Hedge, HolderSeed, KeyClass, KeyError, KeyId, KeyPurpose, PublicKey, SigningKey,
    derive_kem_key_material, kem_derivation_labels,
};
pub use set::{
    AnchorKey, EntryAlg, JsonSetEntry, SetEntry, SetError, SetRefusal, SignatureSet,
    UncoveredReason, Verification, bound_message, evaluate,
};
pub use succession::{SignedSuccession, SuccessionError, SuccessionStatement, TrustAnchor};
