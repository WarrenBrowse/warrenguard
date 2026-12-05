//! Cryptographic suite registries of the WarrenGuard engine.
//!
//! Every format that names an algorithm names it by a `u16` id from one of the
//! registries here, so a new algorithm is a new id rather than a new format,
//! and every implementation (this engine, the sibling-language SDKs) agrees on
//! the numbers through the frozen `vectors/kem_suite_v1.json`.
//!
//! One module per registry family. Today it holds the key-encapsulation
//! suites ([`kem`]); the signature registries take a sibling module of the
//! same shape when they land, re-exported here the same way.

#![forbid(unsafe_code)]

pub mod kem;

pub use kem::{KemSuite, KemSuiteError};
