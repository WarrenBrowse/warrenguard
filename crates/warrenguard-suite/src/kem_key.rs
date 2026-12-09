//! The one decoder of an ML-KEM-768 encapsulation key, shared by every engine
//! component that receives one: the post-quantum seal, the hybrid TLS group
//! and the readers of a published seal key.
//!
//! FIPS 203 section 7.2 requires the encapsulation key check before
//! encapsulation runs: the key decodes, and encoding it back returns the bytes
//! received. Every 12-bit coefficient must already be reduced mod q = 3329.
//! `ml-kem` 0.2 reduces an out-of-range coefficient on decode and returns no
//! error, so a caller that checks the length alone encapsulates to a key other
//! than the one it was given. One decoder means every caller gives the same
//! verdict on the same bytes.
//!
//! Names here carry the role (a checked key), so a caller outside the owner
//! crates names no algorithm (plan rule R11).

use ml_kem::kem::EncapsulationKey;
use ml_kem::{Encoded, EncodedSizeUser, MlKem768Params};
use thiserror::Error;

/// Length in bytes of an ML-KEM-768 encapsulation key.
pub const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;

/// Why bytes are not an acceptable ML-KEM encapsulation key. Carries lengths
/// only, never key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EncapsulationKeyError {
    /// The input is not the length the parameter set fixes.
    #[error("encapsulation key length {got}, expected {expected}")]
    Length {
        /// Observed length.
        got: usize,
        /// Length the parameter set requires.
        expected: usize,
    },
    /// A coefficient is at or above q (FIPS 203 section 7.2 modulus check).
    #[error("encapsulation key fails the modulus check")]
    NotReduced,
}

/// Decodes an ML-KEM-768 encapsulation key and applies the FIPS 203 section
/// 7.2 modulus check.
///
/// # Errors
///
/// [`EncapsulationKeyError::Length`] for a key of the wrong length,
/// [`EncapsulationKeyError::NotReduced`] when a coefficient is at or above q.
pub fn checked_encapsulation_key(
    bytes: &[u8],
) -> Result<EncapsulationKey<MlKem768Params>, EncapsulationKeyError> {
    let encoded = Encoded::<EncapsulationKey<MlKem768Params>>::try_from(bytes).map_err(|_| {
        EncapsulationKeyError::Length {
            got: bytes.len(),
            expected: MLKEM768_ENCAPSULATION_KEY_LEN,
        }
    })?;
    let key = EncapsulationKey::<MlKem768Params>::from_bytes(&encoded);
    if key.as_bytes() != encoded {
        return Err(EncapsulationKeyError::NotReduced);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{B32, KemCore, MlKem768};

    fn valid_key() -> Vec<u8> {
        let (_dk, ek) =
            MlKem768::generate_deterministic(&B32::from([0x11; 32]), &B32::from([0x22; 32]));
        ek.as_bytes().to_vec()
    }

    #[test]
    fn a_valid_key_decodes_to_the_bytes_it_was_given() {
        let bytes = valid_key();
        let key = checked_encapsulation_key(&bytes).expect("a generated key is reduced");
        assert_eq!(key.as_bytes().as_slice(), bytes.as_slice());
    }

    #[test]
    fn an_mlkem_key_with_a_coefficient_at_or_above_q_is_refused() {
        let valid = valid_key();
        // Coefficient 0 is the low 12 bits of the first bytes, little endian:
        // byte 0 and the low nibble of byte 1. q = 3329 = 0xd01; 0xfff is the
        // largest 12-bit value.
        for (low, high) in [(0x01u8, 0x0Du8), (0xFF, 0x0F)] {
            let mut unreduced = valid.clone();
            unreduced[0] = low;
            unreduced[1] = (unreduced[1] & 0xF0) | high;
            assert_eq!(
                checked_encapsulation_key(&unreduced).err(),
                Some(EncapsulationKeyError::NotReduced)
            );
        }
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused_with_both_lengths() {
        let valid = valid_key();
        assert_eq!(
            checked_encapsulation_key(&valid[1..]).err(),
            Some(EncapsulationKeyError::Length {
                got: MLKEM768_ENCAPSULATION_KEY_LEN - 1,
                expected: MLKEM768_ENCAPSULATION_KEY_LEN,
            })
        );
        assert!(matches!(
            checked_encapsulation_key(&[]),
            Err(EncapsulationKeyError::Length { got: 0, .. })
        ));
    }
}
