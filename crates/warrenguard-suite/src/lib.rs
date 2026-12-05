//! Cryptographic suite registries of the WarrenGuard engine.
//!
//! Every format that names an algorithm names it by a `u16` id from one of the
//! registries here, so a new algorithm is a new id rather than a new format,
//! and every implementation (this engine, the sibling-language SDKs) agrees on
//! the numbers through the frozen `vectors/kem_suite_v1.json`.
//!
//! One module per registry. Today it holds the key-encapsulation suites
//! ([`kem`]) and the primitive families they rest on ([`family`]); the
//! signature registries take a sibling module of the same shape when they
//! land, re-exported here the same way. A consumer reads every length from
//! the registry and never writes one as a constant.

#![forbid(unsafe_code)]

pub mod family;
pub mod kem;

pub use family::Family;
pub use kem::{KemSuite, KemSuiteError};
