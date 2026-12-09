//! The seal constructions behind the [`KemSuite`](crate::KemSuite) registry:
//! the primitives a sealed format runs, owned here so the format crates call a
//! role and never a primitive (plan rule R1).
//!
//! - [`classical`]: the `/v1` seal, HPKE base mode with DHKEM(X25519,
//!   HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305 (RFC 9180).
//! - [`packet`]: the authenticated cipher a session seals each datagram with,
//!   under a key used once.
//! - [`kdf`]: the key derivation and the digest the formats build their
//!   schedules and identifiers from.
//! - [`hybrid`] (feature `pq-seal`): the `/v2` X-Wing seal.
//!
//! An error names the step that failed and carries no key, plaintext or
//! ciphertext byte.

pub mod classical;
#[cfg(feature = "pq-seal")]
pub mod hybrid;
pub mod kdf;
pub mod packet;

use thiserror::Error;

/// Why a seal step failed. Opaque on purpose: which check refused a
/// ciphertext is not told to whoever sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SealError {
    /// Key encapsulation or session setup failed.
    #[error("seal setup failed")]
    Setup,
    /// Encryption failed.
    #[error("seal failed")]
    Seal,
    /// Decryption or authentication failed.
    #[error("open failed")]
    Open,
    /// A key could not be derived from the session.
    #[error("key export failed")]
    Export,
    /// A public key, private key or encapsulated key does not decode.
    #[error("malformed key")]
    InvalidKey,
}
