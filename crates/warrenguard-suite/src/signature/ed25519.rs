//! The two written Ed25519 verification rules (plan section 4.3, O4): one
//! rule per registry id, so two verifiers of one format never return two
//! verdicts on the same bytes.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use sha2::{Digest, Sha512};

/// Public key length.
pub(crate) const PUBLIC_KEY_LEN: usize = 32;
/// Signature length.
pub(crate) const SIGNATURE_LEN: usize = 64;
/// Seed length.
pub(crate) const SEED_LEN: usize = 32;

/// A point decoded under the strict rule: it re-encodes to the bytes
/// received and is not of small order.
fn strict_point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    let point = CompressedEdwardsY(*bytes).decompress()?;
    if point.compress().to_bytes() != *bytes || point.is_small_order() {
        return None;
    }
    Some(point)
}

/// Whether `public_key` is acceptable under the strict rule.
pub(crate) fn strict_public_key_is_valid(public_key: &[u8]) -> bool {
    <[u8; 32]>::try_from(public_key).is_ok_and(|key| strict_point(&key).is_some())
}

/// The strict rule of the Ed25519 half of `mldsa65_ed25519_sha512`, four
/// checks in order: canonical `s`; `A` and `R` decode and encode back to the
/// same bytes; neither is a small-order point; the cofactored equation
/// `[8][s]B = [8]R + [8][k]A` (RFC 8032 section 5.1.7, step 3).
pub(crate) fn verify_strict(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        <[u8; PUBLIC_KEY_LEN]>::try_from(public_key),
        <[u8; SIGNATURE_LEN]>::try_from(signature),
    ) else {
        return false;
    };
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
        return false;
    };
    let (Some(a), Some(r)) = (strict_point(&public_key), strict_point(&r_bytes)) else {
        return false;
    };
    let mut hash = Sha512::new();
    hash.update(r_bytes);
    hash.update(public_key);
    hash.update(message);
    let k = Scalar::from_bytes_mod_order_wide(&hash.finalize().into());
    let difference = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &-a, &s) - r;
    difference.mul_by_cofactor().is_identity()
}

/// The legacy rule of the frozen formats, `ed25519_legacy`: `verify_strict`
/// of ed25519-dalek 2.2.
pub(crate) fn verify_legacy(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        <[u8; PUBLIC_KEY_LEN]>::try_from(public_key),
        <[u8; SIGNATURE_LEN]>::try_from(signature),
    ) else {
        return false;
    };
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&public_key) else {
        return false;
    };
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
        .is_ok()
}

/// The public key of a 32-byte seed (RFC 8032 section 5.1.5).
pub(crate) fn public_key(seed: &[u8; SEED_LEN]) -> [u8; PUBLIC_KEY_LEN] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// A deterministic signature (RFC 8032 section 5.1.6).
pub(crate) fn sign(seed: &[u8; SEED_LEN], message: &[u8]) -> [u8; SIGNATURE_LEN] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed)
        .sign(message)
        .to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7; 32];

    #[test]
    fn both_rules_accept_an_honest_signature_and_refuse_another_message() {
        let pk = public_key(&SEED);
        let sig = sign(&SEED, b"body");
        assert!(verify_strict(&pk, b"body", &sig));
        assert!(verify_legacy(&pk, b"body", &sig));
        assert!(!verify_strict(&pk, b"bodz", &sig));
        assert!(!verify_legacy(&pk, b"bodz", &sig));
    }

    #[test]
    fn the_strict_rule_refuses_a_non_canonical_s() {
        let pk = public_key(&SEED);
        let mut sig = sign(&SEED, b"body");
        // s + L: the same scalar mod L, written non-canonically.
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
            sig[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert!(!verify_strict(&pk, b"body", &sig));
    }

    #[test]
    fn the_strict_rule_refuses_a_small_order_key() {
        // The identity point: y = 1, x = 0.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(!strict_public_key_is_valid(&identity));
        assert!(strict_public_key_is_valid(&public_key(&SEED)));
    }

    #[test]
    fn the_strict_rule_refuses_a_non_canonical_point_encoding() {
        // y = p + 1 encodes the identity's y non-canonically.
        let mut bytes = [0xffu8; 32];
        bytes[0] = 0xee;
        bytes[31] = 0x7f;
        assert!(!strict_public_key_is_valid(&bytes));
    }
}
