//! The `/v2` seal key encapsulation,
//! [`KemSuite::XWing768`](crate::KemSuite::XWing768): X-Wing, X25519 +
//! ML-KEM-768 (draft-connolly-cfrg-xwing-kem).
//!
//! The combiner is the exact X-Wing construction, never a XOR of the two
//! component secrets:
//!
//! ```text
//! ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
//! ```
//!
//! where `ss_M` is the ML-KEM-768 shared secret, `ss_X` the X25519 output,
//! `ct_X` the X25519 ephemeral public, `pk_X` the recipient's static X25519
//! public and `XWingLabel` the 6-byte tag `\.//^\`, hashed last. The
//! ciphertext is `ct_M || ct_X`.
//!
//! # Independent component keys
//!
//! X-Wing's native key generation derives both component keys from one
//! 32-byte seed (`expandDecapsulationKey`, [`XWingRecipientSecretKey::derive_from_xwing_seed`]).
//! An exit instead pairs its existing X25519 key, already signed in its
//! descriptor, with an ML-KEM key derived on its own
//! ([`XWingRecipientSecretKey::from_ikm`]). The X-Wing security argument
//! reduces to the combiner given secure ML-KEM and X25519 and holds for
//! independently generated component keys; the official single-seed vectors
//! replay through the same combiner and KEM code.

use kem::Decapsulate;
use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{
    B32, Ciphertext, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
};
use sha3::digest::{ExtendableOutput, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use thiserror::Error;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::kem_key::{EncapsulationKeyError, checked_encapsulation_key};

/// The 6-byte X-Wing domain-separation label, `\.//^\`, hashed last in the
/// combiner. Frozen.
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// ML-KEM-768 encapsulation key (recipient public key) length.
pub const XWING_MLKEM_EK_LEN: usize = crate::kem_key::MLKEM768_ENCAPSULATION_KEY_LEN;

/// ML-KEM-768 ciphertext length.
pub const XWING_MLKEM_CT_LEN: usize = 1088;

/// X25519 public key, ciphertext and shared secret length.
pub const XWING_X25519_LEN: usize = 32;

/// Full X-Wing ciphertext length: `ct_M || ct_X`.
pub const XWING_CT_LEN: usize = XWING_MLKEM_CT_LEN + XWING_X25519_LEN;

/// Domain-separation prefix for expanding an exit's ML-KEM-768 keygen
/// randomness `(d, z)` from its identity-derived input keying material.
/// Frozen: an exit derives the same published ML-KEM key on every boot from
/// its long-lived identity, so changing this string rotates every exit's key.
const MLKEM_IKM_DOMAIN: &[u8] = b"warren-xwing-mlkem768-ikm-v1";

/// Why a hybrid key, ciphertext or encapsulation is refused. Names a field
/// and lengths only, never key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HybridError {
    /// A key or ciphertext field of the wrong length.
    #[error("{field} length {got}, expected {expected}")]
    Length {
        /// The field (`"mlkem768_ek"`, `"mlkem768_ct"`).
        field: &'static str,
        /// Observed length.
        got: usize,
        /// Required length.
        expected: usize,
    },
    /// A key of the right length that fails its decoder (FIPS 203 section
    /// 7.2 for the ML-KEM half).
    #[error("{field} fails its decoder")]
    Rejected {
        /// The field (`"mlkem768_ek"`).
        field: &'static str,
    },
    /// The ML-KEM encapsulation or decapsulation failed (not reachable with
    /// well-formed inputs).
    #[error("hybrid key encapsulation failed")]
    Encapsulation,
}

/// The 32-byte hybrid shared secret. Zeroized on drop; no `Debug`.
///
/// `PartialEq` exists in test builds only: a non-constant-time comparison of
/// secret material has no place in the public API.
#[derive(Clone, ZeroizeOnDrop)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct XWingSharedSecret([u8; 32]);

impl XWingSharedSecret {
    /// The raw 32 bytes, for the caller's key schedule. Never logged.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The X-Wing combiner: `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`.
#[must_use]
pub fn xwing_combiner(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> XWingSharedSecret {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_m);
    hasher.update(ss_x);
    hasher.update(ct_x);
    hasher.update(pk_x);
    hasher.update(XWING_LABEL);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    XWingSharedSecret(out)
}

/// The X-Wing ciphertext: the ML-KEM-768 ciphertext (`ct_M`) and the X25519
/// ephemeral public (`ct_X`), which a format may carry in separate fields.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingCiphertext {
    ct_m: Vec<u8>,
    ct_x: [u8; 32],
}

impl XWingCiphertext {
    /// The ML-KEM-768 ciphertext half.
    #[must_use]
    pub fn mlkem_ct(&self) -> &[u8] {
        &self.ct_m
    }

    /// The X25519 ephemeral public half.
    #[must_use]
    pub fn x25519_ct(&self) -> &[u8; 32] {
        &self.ct_x
    }

    /// Reassemble a ciphertext from its two halves.
    ///
    /// # Errors
    ///
    /// [`HybridError::Length`] if `ct_m` is not [`XWING_MLKEM_CT_LEN`] bytes.
    pub fn from_wire_parts(ct_m: &[u8], ct_x: [u8; 32]) -> Result<Self, HybridError> {
        if ct_m.len() != XWING_MLKEM_CT_LEN {
            return Err(HybridError::Length {
                field: "mlkem768_ct",
                got: ct_m.len(),
                expected: XWING_MLKEM_CT_LEN,
            });
        }
        Ok(Self {
            ct_m: ct_m.to_vec(),
            ct_x,
        })
    }
}

/// A recipient's X-Wing public key: the ML-KEM-768 encapsulation key and the
/// static X25519 public.
#[derive(Clone)]
pub struct XWingRecipientPublicKey {
    ek_m: EncapsulationKey<MlKem768Params>,
    pk_x: [u8; 32],
}

impl XWingRecipientPublicKey {
    /// Builds a recipient key from its two halves, the ML-KEM half checked
    /// by the engine's one decoder.
    ///
    /// # Errors
    ///
    /// [`HybridError::Length`] for an ML-KEM key of the wrong length,
    /// [`HybridError::Rejected`] for one that fails the FIPS 203 section 7.2
    /// modulus check.
    pub fn from_descriptor_bytes(
        mlkem768_ek: &[u8],
        x25519_pubkey: &[u8; 32],
    ) -> Result<Self, HybridError> {
        let ek_m = checked_encapsulation_key(mlkem768_ek).map_err(|e| match e {
            EncapsulationKeyError::Length { got, expected } => HybridError::Length {
                field: "mlkem768_ek",
                got,
                expected,
            },
            _ => HybridError::Rejected {
                field: "mlkem768_ek",
            },
        })?;
        Ok(Self {
            ek_m,
            pk_x: *x25519_pubkey,
        })
    }

    /// The static X25519 public, bound into the combiner.
    #[must_use]
    pub fn x25519_pubkey(&self) -> &[u8; 32] {
        &self.pk_x
    }

    /// The ML-KEM-768 encapsulation key bytes.
    #[must_use]
    pub fn mlkem768_ek_bytes(&self) -> Vec<u8> {
        self.ek_m.as_bytes().to_vec()
    }

    /// The X-Wing public key encoding `ek_M || pk_X`.
    #[must_use]
    pub fn to_xwing_public_bytes(&self) -> Vec<u8> {
        let mut out = self.ek_m.as_bytes().to_vec();
        out.extend_from_slice(&self.pk_x);
        out
    }
}

/// A recipient's X-Wing secret key: the ML-KEM-768 decapsulation key and the
/// static X25519 scalar, both zeroized on drop.
pub struct XWingRecipientSecretKey {
    dk_m: DecapsulationKey<MlKem768Params>,
    sk_x: [u8; 32],
    pk_x: [u8; 32],
}

impl Drop for XWingRecipientSecretKey {
    fn drop(&mut self) {
        // `dk_m` is `ZeroizeOnDrop` in ml-kem; scrub the X25519 scalar here.
        self.sk_x.zeroize();
    }
}

impl XWingRecipientSecretKey {
    fn from_parts(dk_m: DecapsulationKey<MlKem768Params>, sk_x: [u8; 32]) -> Self {
        // The public is recomputed from the scalar so the combiner always
        // binds a `pk_X` consistent with `sk_X`.
        let pk_x = x25519(sk_x, X25519_BASEPOINT_BYTES);
        Self { dk_m, sk_x, pk_x }
    }

    /// A key pair from explicit seeds: ML-KEM `(d, z)` and the X25519
    /// scalar. Test and vector use.
    #[doc(hidden)]
    #[must_use]
    pub fn derive_deterministic(
        d: &[u8; 32],
        z: &[u8; 32],
        sk_x_seed: &[u8; 32],
    ) -> (Self, XWingRecipientPublicKey) {
        let (dk_m, ek_m) = MlKem768::generate_deterministic(&B32::from(*d), &B32::from(*z));
        let sk = Self::from_parts(dk_m, *sk_x_seed);
        let pk = XWingRecipientPublicKey {
            ek_m,
            pk_x: sk.pk_x,
        };
        (sk, pk)
    }

    /// A key pair from an ML-KEM input keying material and an existing
    /// X25519 scalar: `(d, z)` is SHAKE256-expanded from `mlkem_ikm` under a
    /// frozen domain prefix, so a key holder rebuilds the same ML-KEM key on
    /// every boot with no separately stored secret.
    #[must_use]
    pub fn from_ikm(mlkem_ikm: &[u8], sk_x: &[u8; 32]) -> (Self, XWingRecipientPublicKey) {
        let mut expanded = [0u8; 64];
        let mut xof = Shake256::default();
        sha3::digest::Update::update(&mut xof, MLKEM_IKM_DOMAIN);
        sha3::digest::Update::update(&mut xof, mlkem_ikm);
        xof.finalize_xof().read(&mut expanded);
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&expanded[0..32]);
        z.copy_from_slice(&expanded[32..64]);
        expanded.zeroize();
        let out = Self::derive_deterministic(&d, &z, sk_x);
        d.zeroize();
        z.zeroize();
        out
    }

    /// A key pair from an X-Wing native 32-byte seed (`expandDecapsulationKey`):
    /// SHAKE256(seed, 96) splits into the ML-KEM `(d, z)` and the X25519
    /// scalar.
    #[must_use]
    pub fn derive_from_xwing_seed(seed: &[u8; 32]) -> (Self, XWingRecipientPublicKey) {
        let mut expanded = [0u8; 96];
        let mut xof = Shake256::default();
        sha3::digest::Update::update(&mut xof, seed);
        xof.finalize_xof().read(&mut expanded);
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut sk_x = [0u8; 32];
        d.copy_from_slice(&expanded[0..32]);
        z.copy_from_slice(&expanded[32..64]);
        sk_x.copy_from_slice(&expanded[64..96]);
        expanded.zeroize();
        let out = Self::derive_deterministic(&d, &z, &sk_x);
        d.zeroize();
        z.zeroize();
        sk_x.zeroize();
        out
    }

    /// The ML-KEM-768 encapsulation key bytes to publish.
    #[must_use]
    pub fn mlkem768_ek_bytes(&self) -> Vec<u8> {
        self.dk_m.encapsulation_key().as_bytes().to_vec()
    }

    /// The static X25519 public key bytes to publish.
    #[must_use]
    pub fn x25519_pubkey(&self) -> [u8; 32] {
        self.pk_x
    }
}

/// X-Wing encapsulation to `recipient`. `m_seed` is the ML-KEM message
/// randomness and `eph_x_seed` the X25519 ephemeral scalar, both drawn fresh
/// from a CSPRNG by the caller. Returns the ciphertext and the sender's copy
/// of the shared secret.
///
/// # Errors
///
/// [`HybridError::Encapsulation`] if the ML-KEM encapsulation fails (not
/// reachable with valid inputs).
pub fn xwing_encapsulate(
    recipient: &XWingRecipientPublicKey,
    m_seed: &[u8; 32],
    eph_x_seed: &[u8; 32],
) -> Result<(XWingCiphertext, XWingSharedSecret), HybridError> {
    let (ct_m, ss_m) = recipient
        .ek_m
        .encapsulate_deterministic(&B32::from(*m_seed))
        .map_err(|()| HybridError::Encapsulation)?;

    let ct_x = x25519(*eph_x_seed, X25519_BASEPOINT_BYTES);
    let mut ss_x = x25519(*eph_x_seed, recipient.pk_x);

    let mut ss_m_arr = to_array32(ss_m.as_slice());
    let ss = xwing_combiner(&ss_m_arr, &ss_x, &ct_x, &recipient.pk_x);
    ss_m_arr.zeroize();
    ss_x.zeroize();

    let ct = XWingCiphertext {
        ct_m: ct_m.as_slice().to_vec(),
        ct_x,
    };
    Ok((ct, ss))
}

/// X-Wing decapsulation: the shared secret the sender derived.
///
/// # Errors
///
/// [`HybridError::Length`] if the ML-KEM ciphertext half is malformed,
/// [`HybridError::Encapsulation`] if the ML-KEM decapsulation fails.
pub fn xwing_decapsulate(
    secret: &XWingRecipientSecretKey,
    ct: &XWingCiphertext,
) -> Result<XWingSharedSecret, HybridError> {
    let ct_m =
        Ciphertext::<MlKem768>::try_from(ct.ct_m.as_slice()).map_err(|_| HybridError::Length {
            field: "mlkem768_ct",
            got: ct.ct_m.len(),
            expected: XWING_MLKEM_CT_LEN,
        })?;
    let ss_m = secret
        .dk_m
        .decapsulate(&ct_m)
        .map_err(|()| HybridError::Encapsulation)?;

    let mut ss_x = x25519(secret.sk_x, ct.ct_x);
    let mut ss_m_arr = to_array32(ss_m.as_slice());
    let ss = xwing_combiner(&ss_m_arr, &ss_x, &ct.ct_x, &secret.pk_x);
    ss_m_arr.zeroize();
    ss_x.zeroize();
    Ok(ss)
}

/// The exit's X-Wing key pair: its existing classical seal private key as the
/// X25519 half, so `pk_X` equals the published classical key, and an ML-KEM
/// half derived from `mlkem_ikm` ([`XWingRecipientSecretKey::from_ikm`]).
#[must_use]
pub fn derive_exit_xwing_recipient(
    classical_private_key: &super::classical::PrivateKey,
    mlkem_ikm: &[u8],
) -> (XWingRecipientSecretKey, XWingRecipientPublicKey) {
    let sk_x = super::classical::private_key_bytes(classical_private_key);
    XWingRecipientSecretKey::from_ikm(mlkem_ikm, &sk_x)
}

/// Copy a 32-byte slice into a fixed array. The ML-KEM shared key and the
/// X25519 output are both exactly 32 bytes by construction.
fn to_array32(s: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(s);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent SHA3-256 cross-check of the combiner byte layout, computed
    /// with Python `hashlib.sha3_256` over `ss_M || ss_X || ct_X || pk_X ||
    /// label`.
    #[test]
    fn combiner_matches_independent_sha3_256() {
        let got = xwing_combiner(&[0x01; 32], &[0x02; 32], &[0x03; 32], &[0x04; 32]);
        let expected: Vec<u8> = (0..32)
            .map(|i| {
                u8::from_str_radix(
                    &"5c6bfaf8c3ec48ab3cee7c12129b39913b8a7fa1234115da7e1c55608ad19fb6"
                        [2 * i..2 * i + 2],
                    16,
                )
                .expect("hex")
            })
            .collect();
        assert_eq!(got.as_bytes().as_slice(), expected.as_slice());
    }

    #[test]
    fn encapsulate_decapsulate_round_trip_independent_keys() {
        let (sk, pk) =
            XWingRecipientSecretKey::derive_deterministic(&[7u8; 32], &[9u8; 32], &[11u8; 32]);
        let (ct, ss_sender) = xwing_encapsulate(&pk, &[0x21; 32], &[0x22; 32]).expect("encaps");
        assert_eq!(ct.mlkem_ct().len(), XWING_MLKEM_CT_LEN);
        let ss_recv = xwing_decapsulate(&sk, &ct).expect("decaps");
        assert_eq!(ss_sender.as_bytes(), ss_recv.as_bytes());
    }

    #[test]
    fn tampered_mlkem_ct_changes_the_secret() {
        let (sk, pk) =
            XWingRecipientSecretKey::derive_deterministic(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
        let (mut ct, ss_sender) = xwing_encapsulate(&pk, &[0x41; 32], &[0x42; 32]).expect("encaps");
        ct.ct_m[0] ^= 0x01;
        let ss_recv = xwing_decapsulate(&sk, &ct).expect("decaps still returns (implicit reject)");
        assert_ne!(ss_sender.as_bytes(), ss_recv.as_bytes());
    }

    #[test]
    fn from_ikm_is_deterministic_and_distinct_ikm_gives_a_distinct_key() {
        let sk_x = [0x33u8; 32];
        let (sk_a, pk_a) = XWingRecipientSecretKey::from_ikm(b"ikm-one", &sk_x);
        let (_sk_b, pk_b) = XWingRecipientSecretKey::from_ikm(b"ikm-one", &sk_x);
        let (_sk_c, pk_c) = XWingRecipientSecretKey::from_ikm(b"ikm-two", &sk_x);
        assert_eq!(pk_a.mlkem768_ek_bytes(), pk_b.mlkem768_ek_bytes());
        assert_ne!(pk_a.mlkem768_ek_bytes(), pk_c.mlkem768_ek_bytes());
        assert_eq!(&sk_a.x25519_pubkey(), pk_a.x25519_pubkey());
    }

    #[test]
    fn an_unreduced_mlkem_half_is_rejected_and_a_short_one_is_a_length() {
        let (_sk, pk) = XWingRecipientSecretKey::from_ikm(b"unreduced-ikm", &[0x19u8; 32]);
        let mut ek = pk.mlkem768_ek_bytes();
        ek[0] = 0xFF;
        ek[1] |= 0x0F;
        assert_eq!(
            XWingRecipientPublicKey::from_descriptor_bytes(&ek, pk.x25519_pubkey()).err(),
            Some(HybridError::Rejected {
                field: "mlkem768_ek"
            })
        );
        assert_eq!(
            XWingRecipientPublicKey::from_descriptor_bytes(&ek[1..], pk.x25519_pubkey()).err(),
            Some(HybridError::Length {
                field: "mlkem768_ek",
                got: XWING_MLKEM_EK_LEN - 1,
                expected: XWING_MLKEM_EK_LEN,
            })
        );
    }

    #[test]
    fn the_exit_key_pair_reuses_the_classical_key_as_its_x25519_half() {
        let (classical_sk, classical_pk) =
            super::super::classical::derive_key_pair(b"exit classical ikm");
        let (secret, public) = derive_exit_xwing_recipient(&classical_sk, b"exit-mlkem-ikm");
        let published = super::super::classical::public_key_bytes(&classical_pk);
        assert_eq!(secret.x25519_pubkey(), published);
        assert_eq!(public.x25519_pubkey(), &published);
        let (ct, ss_client) = xwing_encapsulate(&public, &[0x71; 32], &[0x72; 32]).expect("encaps");
        let ss_exit = xwing_decapsulate(&secret, &ct).expect("decaps");
        assert_eq!(ss_client.as_bytes(), ss_exit.as_bytes());
    }
}
