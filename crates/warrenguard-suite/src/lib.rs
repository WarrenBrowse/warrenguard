//! Cryptographic suite registries of the WarrenGuard engine.
//!
//! Every format that names an algorithm names it by a `u16` id from one of the
//! registries here, so a new algorithm is a new id rather than a new format,
//! and every implementation (this engine, the sibling-language SDKs) agrees on
//! the numbers through the frozen vectors `vectors/kem_suite_v1.json`,
//! `vectors/sig_suite_v1.json` and `vectors/token_suite_v1.json`.
//!
//! One module per registry: the key-encapsulation suites ([`kem`]), the
//! signature suites ([`sig`]) and the policies over them ([`policy`]), the
//! anonymous-token suites ([`token`]), and the primitive families they rest
//! on ([`family`]). A consumer reads every length
//! from the registry and never writes one as a constant.
//!
//! The registries carry no cryptographic code. The `signatures` feature adds
//! [`signature`]: the backends, the RFC 10073 composites, key derivation,
//! signature sets and succession statements. A datapath crate leaves it off.
//! The `pq-kem` feature adds [`kem_key`], the one checked decoder of a
//! post-quantum encapsulation key; `seal` and `pq-seal` add [`seal`], the
//! seal constructions; `frozen-sig` adds [`frozen`], the signature of the
//! frozen formats.

#![forbid(unsafe_code)]

pub mod family;
pub mod floor;
#[cfg(feature = "frozen-sig")]
pub mod frozen;
pub mod kem;
#[cfg(feature = "pq-kem")]
pub mod kem_key;
pub mod policy;
#[cfg(feature = "seal")]
pub mod seal;
#[cfg(feature = "session")]
pub mod session;
pub mod sig;
#[cfg(feature = "signatures")]
pub mod signature;
pub mod token;

pub use family::{Family, FamilyClass};
pub use floor::{FloorChange, SealFloor};
pub use kem::{KemSuite, KemSuiteError};
pub use policy::{Narrowing, PolicyError, PolicyRow, Requirement, SigPolicy};
pub use sig::{SigAlg, SigAlgError};
pub use token::{TokenSuite, TokenSuiteError};
