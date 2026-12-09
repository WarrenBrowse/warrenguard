//! The signature of the frozen formats, [`SigAlg::FROZEN_FORMATS`]
//! (`ed25519_legacy`): the one Curve25519 key that signs every `/v1` and `/v2`
//! document, verified under its legacy rule, `verify_strict` of
//! ed25519-dalek 2.2.
//!
//! A format crate signs and verifies through the two traits here and never
//! names the primitive. The key types stay the backend's own, under a
//! role-named alias, so a consumer that already holds one passes it as
//! before; the operations are the traits' and nothing else.
//!
//! [`SigAlg::FROZEN_FORMATS`]: crate::SigAlg::FROZEN_FORMATS

use ed25519_dalek::{Signature, Signer};

/// Length of a frozen-format public key.
pub const FROZEN_PUBLIC_KEY_LEN: usize = 32;

/// Length of a frozen-format signature.
pub const FROZEN_SIGNATURE_LEN: usize = 64;

/// A frozen-format public key in its encoding.
pub type FrozenPublicKeyBytes = [u8; FROZEN_PUBLIC_KEY_LEN];

/// A frozen-format signature in its encoding.
pub type FrozenSignatureBytes = [u8; FROZEN_SIGNATURE_LEN];

/// The decoded verifying key of the frozen formats.
pub type FrozenVerifyingKey = ed25519_dalek::VerifyingKey;

/// The signing key of the frozen formats. Zeroized on drop by its backend.
pub type FrozenSigningKey = ed25519_dalek::SigningKey;

/// A key that verifies frozen-format signatures under the legacy rule.
pub trait FrozenVerifier {
    /// The public key, in its encoding.
    fn frozen_public_key(&self) -> FrozenPublicKeyBytes;

    /// Whether `signature` is valid over `message` under the legacy rule.
    fn verify_frozen(&self, message: &[u8], signature: &FrozenSignatureBytes) -> bool;
}

/// A key that signs frozen-format documents.
pub trait FrozenSigner {
    /// The public key of the signer, in its encoding.
    fn frozen_public_key(&self) -> FrozenPublicKeyBytes;

    /// The signature over `message`.
    fn sign_frozen(&self, message: &[u8]) -> FrozenSignatureBytes;
}

impl FrozenVerifier for FrozenVerifyingKey {
    fn frozen_public_key(&self) -> FrozenPublicKeyBytes {
        self.to_bytes()
    }

    fn verify_frozen(&self, message: &[u8], signature: &FrozenSignatureBytes) -> bool {
        self.verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    }
}

/// A public key held in its encoding: decoded at each verification, and an
/// encoding that does not decode verifies nothing.
impl FrozenVerifier for FrozenPublicKeyBytes {
    fn frozen_public_key(&self) -> FrozenPublicKeyBytes {
        *self
    }

    fn verify_frozen(&self, message: &[u8], signature: &FrozenSignatureBytes) -> bool {
        frozen_verifying_key(self).is_some_and(|key| key.verify_frozen(message, signature))
    }
}

impl<T: FrozenVerifier + ?Sized> FrozenVerifier for &T {
    fn frozen_public_key(&self) -> FrozenPublicKeyBytes {
        (**self).frozen_public_key()
    }

    fn verify_frozen(&self, message: &[u8], signature: &FrozenSignatureBytes) -> bool {
        (**self).verify_frozen(message, signature)
    }
}

impl FrozenSigner for FrozenSigningKey {
    fn frozen_public_key(&self) -> FrozenPublicKeyBytes {
        self.verifying_key().to_bytes()
    }

    fn sign_frozen(&self, message: &[u8]) -> FrozenSignatureBytes {
        self.sign(message).to_bytes()
    }
}

impl<T: FrozenSigner + ?Sized> FrozenSigner for &T {
    fn frozen_public_key(&self) -> FrozenPublicKeyBytes {
        (**self).frozen_public_key()
    }

    fn sign_frozen(&self, message: &[u8]) -> FrozenSignatureBytes {
        (**self).sign_frozen(message)
    }
}

/// Decodes a frozen-format public key, `None` for an encoding that is not a
/// point.
#[must_use]
pub fn frozen_verifying_key(bytes: &FrozenPublicKeyBytes) -> Option<FrozenVerifyingKey> {
    FrozenVerifyingKey::from_bytes(bytes).ok()
}

/// The signing key of a 32-byte frozen-format seed.
#[must_use]
pub fn frozen_signing_key(seed: &[u8; FROZEN_PUBLIC_KEY_LEN]) -> FrozenSigningKey {
    FrozenSigningKey::from_bytes(seed)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::Verifier;

    use super::*;

    #[test]
    fn a_signature_verifies_under_its_key_and_nothing_else() {
        let signer = frozen_signing_key(&[7; 32]);
        let signature = signer.sign_frozen(b"body");
        let key = frozen_verifying_key(&signer.frozen_public_key()).expect("a point");
        assert!(key.verify_frozen(b"body", &signature));
        assert!(!key.verify_frozen(b"bodz", &signature));
        let other = frozen_signing_key(&[8; 32]).frozen_public_key();
        assert!(!other.verify_frozen(b"body", &signature));
    }

    #[test]
    fn a_key_held_as_bytes_verifies_as_its_decoded_key_does() {
        let signer = frozen_signing_key(&[9; 32]);
        let signature = signer.sign_frozen(b"body");
        let bytes = signer.frozen_public_key();
        assert!(bytes.verify_frozen(b"body", &signature));
        assert_eq!(bytes.frozen_public_key(), bytes);
    }

    #[test]
    fn an_encoding_that_is_not_a_point_verifies_nothing() {
        // y = 2 is not the y-coordinate of a curve point.
        let mut not_a_point = [0u8; 32];
        not_a_point[0] = 2;
        assert!(frozen_verifying_key(&not_a_point).is_none());
        assert!(!not_a_point.verify_frozen(b"body", &[0; 64]));
    }

    #[test]
    fn the_legacy_rule_refuses_a_small_order_key() {
        // The identity point as key and as R, with s = 0: the lenient
        // equation [s]B = R + [k]A holds for every message, and the strict
        // rule refuses the small-order key.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut signature = [0u8; 64];
        signature[0] = 1;
        let key = frozen_verifying_key(&identity).expect("the identity is a valid encoding");
        assert!(
            key.verify(b"body", &Signature::from_bytes(&signature))
                .is_ok(),
            "the lenient rule accepts it, so this case tells the two apart"
        );
        assert!(!identity.verify_frozen(b"body", &signature));
    }
}
