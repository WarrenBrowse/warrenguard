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

/// Why a recipient public key is refused by its suite's decoder. Names the
/// check only, never a key byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PublicKeyError {
    /// The key is not the length its suite gives its public key.
    #[error("public key of {got} bytes, its suite takes {expected}")]
    Length {
        /// Observed length.
        got: usize,
        /// The suite's public key length.
        expected: usize,
    },
    /// The key has the right length and fails its suite's decoder (for the
    /// ML-KEM half of X-Wing, the FIPS 203 section 7.2 modulus check).
    #[error("public key fails its suite's decoder")]
    Rejected,
}

/// Checks a recipient public key of `suite`, in the encoding the suite gives
/// its public key, with the decoder of that suite: the one function a reader
/// of a key named by its registry number calls, so every format that carries
/// such a key gives one verdict on the same bytes.
///
/// # Errors
///
/// [`PublicKeyError::Length`] for another length than the suite's,
/// [`PublicKeyError::Rejected`] for a key its decoder refuses.
#[cfg(feature = "pq-seal")]
pub fn check_public_key(suite: crate::KemSuite, bytes: &[u8]) -> Result<(), PublicKeyError> {
    let expected = suite.public_key_len();
    if bytes.len() != expected {
        return Err(PublicKeyError::Length {
            got: bytes.len(),
            expected,
        });
    }
    match suite {
        crate::KemSuite::Dhkem => {
            let key: &[u8; classical::KEY_LEN] =
                bytes.try_into().map_err(|_| PublicKeyError::Rejected)?;
            classical::public_key_from_bytes(key)
                .map(|_| ())
                .map_err(|_| PublicKeyError::Rejected)
        }
        crate::KemSuite::XWing768 => {
            let (lattice, classical_half) = bytes.split_at(hybrid::XWING_MLKEM_EK_LEN);
            let classical_half: &[u8; hybrid::XWING_X25519_LEN] = classical_half
                .try_into()
                .map_err(|_| PublicKeyError::Rejected)?;
            hybrid::XWingRecipientPublicKey::from_descriptor_bytes(lattice, classical_half)
                .map(|_| ())
                .map_err(|_| PublicKeyError::Rejected)
        }
    }
}

#[cfg(all(test, feature = "pq-seal"))]
mod tests {
    use super::*;
    use crate::KemSuite;

    #[test]
    fn every_implemented_suite_checks_its_own_key_and_refuses_another_length() {
        let (_, hybrid_key) =
            hybrid::XWingRecipientSecretKey::derive_deterministic(&[1; 32], &[2; 32], &[3; 32]);
        let hybrid_bytes = hybrid_key.to_xwing_public_bytes();
        let classical_bytes = *hybrid_key.x25519_pubkey();
        assert_eq!(check_public_key(KemSuite::XWing768, &hybrid_bytes), Ok(()));
        assert_eq!(check_public_key(KemSuite::Dhkem, &classical_bytes), Ok(()));
        assert_eq!(
            check_public_key(KemSuite::Dhkem, &hybrid_bytes),
            Err(PublicKeyError::Length {
                got: hybrid_bytes.len(),
                expected: KemSuite::Dhkem.public_key_len(),
            })
        );
    }

    #[test]
    fn a_hybrid_key_whose_lattice_half_fails_its_modulus_check_is_rejected() {
        let (_, hybrid_key) =
            hybrid::XWingRecipientSecretKey::derive_deterministic(&[1; 32], &[2; 32], &[3; 32]);
        let mut bytes = hybrid_key.to_xwing_public_bytes();
        // The first 12-bit coefficient set to 4095, above q = 3329.
        bytes[0] = 0xff;
        bytes[1] |= 0x0f;
        assert_eq!(
            check_public_key(KemSuite::XWing768, &bytes),
            Err(PublicKeyError::Rejected)
        );
    }
}
