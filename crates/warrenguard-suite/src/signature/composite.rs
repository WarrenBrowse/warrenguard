//! The RFC 10073 composites (Composite ML-DSA, Standards Track, November
//! 2026), as plan rule R4 calls them: one key, one signature, both halves
//! must verify, empty application context.
//!
//! Sign and Verify of RFC 10073 sections 3.2 and 3.3: the message
//! representative is `M' = Prefix || Label || len(ctx) || ctx || PH(M)` with
//! the prefix `"CompositeAlgorithmSignatures2025"` (section 2.2), the label of
//! section 6 and `PH` = SHA-512 for both combinations; the ML-DSA half signs
//! `M'` with the label as its own context, the traditional half signs `M'`.
//! Serialization is section 4: public key `mldsaPK || tradPK`, signature
//! `mldsaSig || tradSig`, private key `mldsaSeed || tradSK`. Warren keeps the
//! private key as key material (plan rule R7): for `MLDSA65-Ed25519-SHA512`
//! that is the RFC's own 64 bytes; for `MLDSA87-ECDSA-P384-SHA512` the
//! traditional part is the 56 bytes the P-384 scalar derives from, in place of
//! an RFC 5915 `ECPrivateKey`, which section 3.1.1 allows for a key that never
//! leaves its module.

use sha2::{Digest, Sha512};

use super::backend::{ML_DSA, MlDsaBackend, MlDsaVariant};
use super::{ecdsa_p384, ed25519};
use crate::SigAlg;

const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// The two combinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Combination {
    MlDsa65Ed25519,
    MlDsa87EcdsaP384,
}

impl Combination {
    pub(crate) const fn of(alg: SigAlg) -> Option<Self> {
        match alg {
            SigAlg::MlDsa65Ed25519 => Some(Self::MlDsa65Ed25519),
            SigAlg::MlDsa87EcdsaP384 => Some(Self::MlDsa87EcdsaP384),
            SigAlg::Ed25519Legacy | SigAlg::SlhDsaSha2_256s | SigAlg::SlhDsaSha2_192s => None,
            #[cfg(feature = "agility-drill")]
            SigAlg::AgilityDrill => None,
        }
    }

    const fn alg(self) -> SigAlg {
        match self {
            Self::MlDsa65Ed25519 => SigAlg::MlDsa65Ed25519,
            Self::MlDsa87EcdsaP384 => SigAlg::MlDsa87EcdsaP384,
        }
    }

    const fn mldsa(self) -> MlDsaVariant {
        match self {
            Self::MlDsa65Ed25519 => MlDsaVariant::MlDsa65,
            Self::MlDsa87EcdsaP384 => MlDsaVariant::MlDsa87,
        }
    }

    fn label(self) -> &'static [u8] {
        self.alg().composite_label().unwrap_or_default().as_bytes()
    }

    /// `M'` with an empty `ctx`.
    pub(crate) fn message_representative(self, message: &[u8]) -> Vec<u8> {
        let label = self.label();
        let mut out = Vec::with_capacity(PREFIX.len() + label.len() + 1 + 64);
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(label);
        out.push(0);
        out.extend_from_slice(&Sha512::digest(message));
        out
    }

    fn mldsa_seed(material: &[u8]) -> Option<&[u8; 32]> {
        material.get(..32)?.try_into().ok()
    }

    /// The composite public key of `material` (of the registry's length).
    pub(crate) fn public_key(self, material: &[u8]) -> Option<Vec<u8>> {
        if material.len() != self.alg().key_material_len() {
            return None;
        }
        let seed = Self::mldsa_seed(material)?;
        let mut out = ML_DSA.public_key(self.mldsa(), seed);
        match self {
            Self::MlDsa65Ed25519 => {
                out.extend_from_slice(&ed25519::public_key(material.get(32..)?.try_into().ok()?));
            }
            Self::MlDsa87EcdsaP384 => {
                out.extend(ecdsa_p384::public_key(
                    material.get(32..)?.try_into().ok()?,
                )?);
            }
        }
        Some(out)
    }

    /// `Composite-ML-DSA.Sign(sk, message, "")`, the ML-DSA half hedged with
    /// `rnd`.
    pub(crate) fn sign(self, material: &[u8], message: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        if material.len() != self.alg().key_material_len() {
            return None;
        }
        let representative = self.message_representative(message);
        let seed = Self::mldsa_seed(material)?;
        let mut out = ML_DSA.sign(self.mldsa(), seed, &representative, self.label(), rnd)?;
        match self {
            Self::MlDsa65Ed25519 => out.extend_from_slice(&ed25519::sign(
                material.get(32..)?.try_into().ok()?,
                &representative,
            )),
            Self::MlDsa87EcdsaP384 => out.extend(ecdsa_p384::sign(
                material.get(32..)?.try_into().ok()?,
                &representative,
            )?),
        }
        Some(out)
    }

    /// Whether `public_key` decodes: the right length, and a traditional half
    /// its own rule accepts (any bytes of the right length are an ML-DSA key,
    /// FIPS 204 Algorithm 23).
    pub(crate) fn public_key_is_valid(self, public_key: &[u8]) -> bool {
        if public_key.len() != self.alg().public_key_len() {
            return false;
        }
        let trad = &public_key[self.mldsa().public_key_len()..];
        match self {
            Self::MlDsa65Ed25519 => ed25519::strict_public_key_is_valid(trad),
            Self::MlDsa87EcdsaP384 => ecdsa_p384::public_key_is_valid(trad),
        }
    }

    /// `Composite-ML-DSA.Verify(pk, message, signature, "")`: valid only when
    /// both halves verify. Any malformed input is `false`.
    pub(crate) fn verify(self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != self.alg().public_key_len()
            || signature.len() > self.alg().max_signature_len()
            || signature.len() <= self.mldsa().signature_len()
        {
            return false;
        }
        let (mldsa_pk, trad_pk) = public_key.split_at(self.mldsa().public_key_len());
        let (mldsa_sig, trad_sig) = signature.split_at(self.mldsa().signature_len());
        let representative = self.message_representative(message);
        if !ML_DSA.verify(
            self.mldsa(),
            mldsa_pk,
            &representative,
            self.label(),
            mldsa_sig,
        ) {
            return false;
        }
        match self {
            Self::MlDsa65Ed25519 => ed25519::verify_strict(trad_pk, &representative, trad_sig),
            Self::MlDsa87EcdsaP384 => ecdsa_p384::verify(trad_pk, &representative, trad_sig),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_representative_is_the_rfc_10073_layout() {
        let representative = Combination::MlDsa65Ed25519.message_representative(b"m");
        assert!(
            representative
                .starts_with(b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA65-Ed25519-SHA512\x00")
        );
        assert_eq!(representative.len(), 32 + 30 + 1 + 64);
        assert!(representative.ends_with(&Sha512::digest(b"m")));
    }
}
