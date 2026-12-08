//! ECDSA on P-384 with SHA-384, the classical half of
//! `mldsa87_ecdsa_p384_sha512`, encoded as RFC 10073 section 4 requires: the
//! public key an uncompressed SEC 1 point, the signature a DER
//! `Ecdsa-Sig-Value` (RFC 3279 section 2.2.3). Signing takes its nonce from
//! RFC 6979 (deterministic), so a vector fixes the bytes.
//!
//! The private scalar comes from key material, never from a random draw
//! (plan rule R7): FIPS 186-5 Appendix A.2.1, "ECC Key Pair Generation Using
//! Extra Random Bits", over 56 bytes `c` (the 384 bits of the order plus 64):
//! `d = (c mod (n - 1)) + 1`.

use p384::ecdsa::signature::{Signer, Verifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// Uncompressed SEC 1 public key length.
pub(crate) const PUBLIC_KEY_LEN: usize = 1 + 2 * 48;
/// Bytes the scalar derivation reads.
pub(crate) const SCALAR_MATERIAL_LEN: usize = 56;
/// Longest DER `Ecdsa-Sig-Value`: two 49-byte integers and three headers.
pub(crate) const MAX_SIGNATURE_LEN: usize = 2 + 2 * (2 + 49);

/// `n - 1` of P-384, as six 64-bit limbs, least significant first.
const ORDER_MINUS_ONE: [u64; 6] = [
    0xecec_196a_ccc5_2972,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// `(c mod (n - 1)) + 1` as 48 big-endian bytes, by a shift-and-subtract
/// over the 448 bits of `c` whose subtraction is selected by mask, so the
/// work does not depend on the secret.
fn scalar_bytes(material: &[u8; SCALAR_MATERIAL_LEN]) -> Zeroizing<[u8; 48]> {
    let mut rem = Zeroizing::new([0u64; 7]);
    for byte in material {
        for bit in (0..8).rev() {
            let mut carry = u64::from((byte >> bit) & 1);
            for limb in rem.iter_mut() {
                let next = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            let mut diff = [0u64; 7];
            let mut borrow = 0u64;
            for (i, limb) in rem.iter().enumerate() {
                let m = ORDER_MINUS_ONE.get(i).copied().unwrap_or(0);
                let (d1, b1) = limb.overflowing_sub(m);
                let (d2, b2) = d1.overflowing_sub(borrow);
                diff[i] = d2;
                borrow = u64::from(b1 | b2);
            }
            // borrow == 0 means rem >= n - 1: keep the difference.
            let keep_diff = borrow.wrapping_sub(1);
            for (limb, d) in rem.iter_mut().zip(diff) {
                *limb = (d & keep_diff) | (*limb & !keep_diff);
            }
        }
    }
    let mut carry = 1u64;
    for limb in rem.iter_mut() {
        let (sum, overflow) = limb.overflowing_add(carry);
        *limb = sum;
        carry = u64::from(overflow);
    }
    let mut out = Zeroizing::new([0u8; 48]);
    for (i, limb) in rem.iter().take(6).enumerate() {
        out[48 - 8 * (i + 1)..48 - 8 * i].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

/// The signing key of 56 bytes of key material.
fn signing_key(material: &[u8; SCALAR_MATERIAL_LEN]) -> Option<SigningKey> {
    let bytes = scalar_bytes(material);
    SigningKey::from_slice(bytes.as_slice()).ok()
}

/// The uncompressed public key of the scalar `material` derives.
pub(crate) fn public_key(material: &[u8; SCALAR_MATERIAL_LEN]) -> Option<Vec<u8>> {
    let key = signing_key(material)?;
    Some(key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
}

/// ECDSA-SHA384 over `message` with the RFC 6979 nonce, DER encoded.
pub(crate) fn sign(material: &[u8; SCALAR_MATERIAL_LEN], message: &[u8]) -> Option<Vec<u8>> {
    let key = signing_key(material)?;
    let signature: Signature = key.try_sign(message).ok()?;
    let (r, s) = signature.split_bytes();
    Some(der_encode(&r, &s))
}

fn parse_public_key(public_key: &[u8]) -> Option<VerifyingKey> {
    if public_key.len() != PUBLIC_KEY_LEN || public_key.first() != Some(&0x04) {
        return None;
    }
    VerifyingKey::from_sec1_bytes(public_key).ok()
}

/// Whether `public_key` is an uncompressed point of the curve.
pub(crate) fn public_key_is_valid(public_key: &[u8]) -> bool {
    parse_public_key(public_key).is_some()
}

/// Verify a DER signature over `message`. Any malformed input is `false`.
pub(crate) fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Some(key) = parse_public_key(public_key) else {
        return false;
    };
    let Some((r, s)) = der_decode(signature) else {
        return false;
    };
    let Ok(signature) = Signature::from_scalars(r, s) else {
        return false;
    };
    key.verify(message, &signature).is_ok()
}

fn der_integer(value: &[u8; 48], out: &mut Vec<u8>) {
    let start = value.iter().position(|b| *b != 0).unwrap_or(47);
    let digits = &value[start..];
    let pad = digits.first().is_some_and(|b| b & 0x80 != 0);
    out.push(0x02);
    out.push(u8::try_from(digits.len() + usize::from(pad)).unwrap_or(u8::MAX));
    if pad {
        out.push(0);
    }
    out.extend_from_slice(digits);
}

fn der_encode(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(MAX_SIGNATURE_LEN);
    for value in [r, s] {
        let mut fixed = [0u8; 48];
        fixed[48 - value.len().min(48)..].copy_from_slice(&value[value.len().saturating_sub(48)..]);
        der_integer(&fixed, &mut body);
    }
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(0x30);
    out.push(u8::try_from(body.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(&body);
    out
}

/// One strict DER INTEGER at `at`: positive, minimally encoded, at most 48
/// value bytes; returns it left-padded to 48 bytes and the next offset.
fn der_read_integer(input: &[u8], at: usize) -> Option<([u8; 48], usize)> {
    if input.get(at) != Some(&0x02) {
        return None;
    }
    let len = usize::from(*input.get(at + 1)?);
    let body = input.get(at + 2..at + 2 + len)?;
    let (&first, rest) = body.split_first()?;
    if first & 0x80 != 0 || (first == 0 && rest.first().is_none_or(|b| b & 0x80 == 0)) {
        return None;
    }
    let digits = if first == 0 { rest } else { body };
    if digits.len() > 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out[48 - digits.len()..].copy_from_slice(digits);
    Some((out, at + 2 + len))
}

fn der_decode(input: &[u8]) -> Option<([u8; 48], [u8; 48])> {
    if input.len() < 2
        || input[0] != 0x30
        || input[1] >= 0x80
        || usize::from(input[1]) != input.len() - 2
    {
        return None;
    }
    let (r, next) = der_read_integer(input, 2)?;
    let (s, end) = der_read_integer(input, next)?;
    (end == input.len()).then_some((r, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scalar_is_c_mod_n_minus_one_plus_one() {
        // c = 0 gives d = 1; c = n - 1 gives d = 1 again; c = n - 2 gives n - 1.
        let zero = [0u8; SCALAR_MATERIAL_LEN];
        let mut one = [0u8; 48];
        one[47] = 1;
        assert_eq!(*scalar_bytes(&zero), one);
        let mut n_minus_one = [0u8; SCALAR_MATERIAL_LEN];
        for (i, limb) in ORDER_MINUS_ONE.iter().enumerate() {
            n_minus_one[56 - 8 * (i + 1)..56 - 8 * i].copy_from_slice(&limb.to_be_bytes());
        }
        assert_eq!(*scalar_bytes(&n_minus_one), one);
        let mut n_minus_two = n_minus_one;
        n_minus_two[55] -= 1;
        assert_eq!(scalar_bytes(&n_minus_two)[..], n_minus_one[8..]);
    }

    #[test]
    fn a_signature_verifies_and_survives_its_der_round_trip() {
        let material = [9u8; SCALAR_MATERIAL_LEN];
        let pk = public_key(&material).expect("a key");
        let sig = sign(&material, b"body").expect("a signature");
        assert!(verify(&pk, b"body", &sig));
        assert!(!verify(&pk, b"bodz", &sig));
        let (r, s) = der_decode(&sig).expect("strict DER");
        assert_eq!(der_encode(&r, &s), sig);
    }

    #[test]
    fn a_non_minimal_der_integer_is_refused() {
        let material = [9u8; SCALAR_MATERIAL_LEN];
        let pk = public_key(&material).expect("a key");
        let sig = sign(&material, b"body").expect("a signature");
        let (r, s) = der_decode(&sig).expect("strict DER");
        // Re-encode r with one superfluous leading zero byte.
        let mut body = vec![0x02, 50, 0x00, 0x00];
        body.extend_from_slice(&r);
        der_integer(&s, &mut body);
        let mut bad = vec![0x30, u8::try_from(body.len()).expect("short")];
        bad.extend_from_slice(&body);
        assert!(!verify(&pk, b"body", &bad));
    }

    #[test]
    fn a_compressed_public_key_is_refused() {
        let material = [9u8; SCALAR_MATERIAL_LEN];
        let pk = public_key(&material).expect("a key");
        assert!(public_key_is_valid(&pk));
        let mut compressed = vec![0x02 | (pk[96] & 1)];
        compressed.extend_from_slice(&pk[1..49]);
        assert!(!public_key_is_valid(&compressed));
    }
}
