//! The key derivation (HKDF-SHA256, RFC 5869) and the digest (SHA-256) the
//! sealed formats build their key schedules and identifiers from.

use hkdf::Hkdf;
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::SealError;

/// Length of a pseudorandom key and of a digest.
pub const DIGEST_LEN: usize = 32;

/// A pseudorandom key (`HKDF-Extract` output). Zeroized on drop; no `Clone`,
/// no `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct Prk([u8; DIGEST_LEN]);

impl Prk {
    /// `HKDF-Extract(salt, ikm)`.
    #[must_use]
    pub fn extract(salt: &[u8], ikm: &[u8]) -> Self {
        // Filled in place, so no second named copy of the key sits on the
        // stack. The keyed `Hkdf` that `extract` also returns is dropped
        // without zeroizing, a residue the `hkdf` crate leaves.
        let mut this = Self([0u8; DIGEST_LEN]);
        let (mut prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        this.0.copy_from_slice(&prk);
        prk.as_mut_slice().zeroize();
        this
    }

    /// `HKDF-Expand(self, info)` into `out`.
    ///
    /// The keyed HMAC is rebuilt on every call on purpose: a cached one
    /// would hold an unzeroized key-equivalent midstate as long as the
    /// cache lives.
    ///
    /// # Errors
    ///
    /// [`SealError::Export`] for an output longer than 255 digests.
    pub fn expand(&self, info: &[u8], out: &mut [u8]) -> Result<(), SealError> {
        Hkdf::<Sha256>::from_prk(&self.0)
            .map_err(|_| SealError::Export)?
            .expand(info, out)
            .map_err(|_| SealError::Export)
    }
}

/// `HKDF(salt, ikm, info)` into `out`: extract, then expand.
///
/// # Errors
///
/// [`SealError::Export`] for an output longer than 255 digests.
pub fn derive(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), SealError> {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .map_err(|_| SealError::Export)
}

/// The digest of the concatenation of `parts`.
#[must_use]
pub fn digest(parts: &[&[u8]]) -> [u8; DIGEST_LEN] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// RFC 5869 appendix A.1.
    #[test]
    fn derivation_matches_rfc_5869_test_case_1() {
        let ikm = [0x0b; 22];
        let salt = hex32("000102030405060708090a0b0c");
        let info = hex32("f0f1f2f3f4f5f6f7f8f9");
        let okm = hex32(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );
        let mut out = vec![0u8; okm.len()];
        derive(&salt, &ikm, &info, &mut out).expect("derive");
        assert_eq!(out, okm);

        let mut again = vec![0u8; okm.len()];
        Prk::extract(&salt, &ikm)
            .expand(&info, &mut again)
            .expect("expand");
        assert_eq!(again, okm);
    }

    #[test]
    fn an_output_longer_than_255_digests_is_refused() {
        let mut out = vec![0u8; 255 * DIGEST_LEN + 1];
        assert_eq!(derive(b"", b"ikm", b"", &mut out), Err(SealError::Export));
    }

    /// FIPS 180-2 example "abc", split across two parts.
    #[test]
    fn digest_hashes_the_concatenation_of_its_parts() {
        assert_eq!(
            digest(&[b"a", b"bc"]).to_vec(),
            hex32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }
}
