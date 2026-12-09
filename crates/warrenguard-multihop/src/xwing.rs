//! X-Wing hybrid KEM: X25519 + ML-KEM-768 (draft-connolly-cfrg-xwing-kem),
//! the key encapsulation of the `/v2` post-quantum multihop seal.
//!
//! The construction lives in `warrenguard_suite::seal::hybrid`, which owns
//! the primitives (plan rule R1). This module keeps the engine's public names
//! and reports every refusal as a [`MultihopError`], so a caller of the
//! multihop crate sees the same types and errors it always has.

use crate::errors::MultihopError;
use warrenguard_suite::seal::hybrid as suite;

pub use warrenguard_suite::seal::hybrid::{
    XWING_CT_LEN, XWING_LABEL, XWING_MLKEM_CT_LEN, XWING_MLKEM_EK_LEN, XWING_X25519_LEN,
    XWingCiphertext, XWingSharedSecret, xwing_combiner,
};

/// The recipient (exit) X-Wing public key: an ML-KEM-768 encapsulation key plus
/// the static X25519 public key. Built by the client from the exit's SIGNED
/// descriptor before sealing.
#[derive(Clone)]
pub struct XWingRecipientPublicKey(pub(crate) suite::XWingRecipientPublicKey);

impl XWingRecipientPublicKey {
    /// Parse a recipient public key from the exit's descriptor material: the
    /// raw ML-KEM-768 encapsulation key (1184 bytes) and the static X25519
    /// public (32 bytes).
    ///
    /// # Errors
    ///
    /// [`MultihopError::PqKeyLength`] if the ML-KEM key is not
    /// [`XWING_MLKEM_EK_LEN`] bytes, [`MultihopError::PqKeyRejected`] if it
    /// fails the FIPS 203 section 7.2 modulus check.
    pub fn from_descriptor_bytes(
        mlkem768_ek: &[u8],
        x25519_pubkey: &[u8; 32],
    ) -> Result<Self, MultihopError> {
        Ok(Self(suite::XWingRecipientPublicKey::from_descriptor_bytes(
            mlkem768_ek,
            x25519_pubkey,
        )?))
    }

    /// The static X25519 recipient public (`pk_X`), bound into the combiner.
    #[must_use]
    pub fn x25519_pubkey(&self) -> &[u8; 32] {
        self.0.x25519_pubkey()
    }

    /// The ML-KEM-768 encapsulation key bytes (1184) to publish in the
    /// descriptor `exit_mlkem768_pubkey` field.
    #[must_use]
    pub fn mlkem768_ek_bytes(&self) -> Vec<u8> {
        self.0.mlkem768_ek_bytes()
    }

    /// The X-Wing public key encoding `ek_M || pk_X` (1216 bytes). Test/vector
    /// use only (the wire carries the two halves in separate fields).
    #[doc(hidden)]
    #[must_use]
    pub fn to_xwing_public_bytes(&self) -> Vec<u8> {
        self.0.to_xwing_public_bytes()
    }
}

/// The recipient (exit) X-Wing secret key: an ML-KEM-768 decapsulation key plus
/// the static X25519 secret. Both halves are zeroized on drop.
pub struct XWingRecipientSecretKey(pub(crate) suite::XWingRecipientSecretKey);

impl XWingRecipientSecretKey {
    fn pair(
        (secret, public): (
            suite::XWingRecipientSecretKey,
            suite::XWingRecipientPublicKey,
        ),
    ) -> (Self, XWingRecipientPublicKey) {
        (Self(secret), XWingRecipientPublicKey(public))
    }

    /// Deterministically derive a recipient keypair from test seeds. ML-KEM
    /// keygen uses `(d, z)`; the X25519 scalar is `sk_x_seed`. Test/vector use
    /// only.
    #[doc(hidden)]
    #[must_use]
    pub fn derive_deterministic(
        d: &[u8; 32],
        z: &[u8; 32],
        sk_x_seed: &[u8; 32],
    ) -> (Self, XWingRecipientPublicKey) {
        Self::pair(suite::XWingRecipientSecretKey::derive_deterministic(
            d, z, sk_x_seed,
        ))
    }

    /// Deterministically derive a recipient keypair from an ML-KEM input keying
    /// material and the exit's EXISTING X25519 secret scalar, so an exit
    /// reconstructs the SAME ML-KEM key on every boot from its long-lived
    /// identity with no separately persisted secret.
    #[must_use]
    pub fn from_ikm(mlkem_ikm: &[u8], sk_x: &[u8; 32]) -> (Self, XWingRecipientPublicKey) {
        Self::pair(suite::XWingRecipientSecretKey::from_ikm(mlkem_ikm, sk_x))
    }

    /// The ML-KEM-768 encapsulation key bytes to publish in the descriptor.
    #[doc(hidden)]
    #[must_use]
    pub fn mlkem768_ek_bytes(&self) -> Vec<u8> {
        self.0.mlkem768_ek_bytes()
    }

    /// The static X25519 public key bytes to publish in the descriptor.
    #[doc(hidden)]
    #[must_use]
    pub fn x25519_pubkey(&self) -> [u8; 32] {
        self.0.x25519_pubkey()
    }

    /// Derive a recipient keypair from an X-Wing native 32-byte seed via
    /// `expandDecapsulationKey`. The KAT replays the official single-seed
    /// vectors through it, and the route admission `v2` key derives from it;
    /// an exit's seal key keeps independent component keys because its X25519
    /// half is also its `/v1` key.
    #[must_use]
    pub fn derive_from_xwing_seed(seed: &[u8; 32]) -> (Self, XWingRecipientPublicKey) {
        Self::pair(suite::XWingRecipientSecretKey::derive_from_xwing_seed(seed))
    }
}

/// Intermediate + final values of an end-to-end X-Wing flow, produced by
/// [`xwing_reference_flow`] for the KAT.
#[doc(hidden)]
pub struct XWingReferenceOutput {
    /// X-Wing public key `ek_M || pk_X` (1216 bytes).
    pub public_key: Vec<u8>,
    /// X-Wing ciphertext `ct_M || ct_X` (1120 bytes).
    pub ciphertext: Vec<u8>,
    /// Shared secret computed by encapsulation.
    pub shared_secret_encaps: [u8; 32],
    /// Shared secret recovered by decapsulation (must equal the encaps one).
    pub shared_secret_decaps: [u8; 32],
}

/// Run the full X-Wing native flow (single-seed keygen -> derandomized encaps ->
/// decaps) through Warren's production combiner and KEM code, so a KAT can
/// assert against the official draft vectors. `eseed[0..32]` is the ML-KEM
/// message, `eseed[32..64]` the X25519 ephemeral scalar.
///
/// # Errors
///
/// Propagates any [`MultihopError`] from encaps/decaps (not reachable for
/// well-formed vectors).
#[doc(hidden)]
pub fn xwing_reference_flow(
    seed: &[u8; 32],
    eseed: &[u8; 64],
) -> Result<XWingReferenceOutput, MultihopError> {
    let (sk, pk) = XWingRecipientSecretKey::derive_from_xwing_seed(seed);
    let mut m_seed = [0u8; 32];
    let mut eph_x_seed = [0u8; 32];
    m_seed.copy_from_slice(&eseed[0..32]);
    eph_x_seed.copy_from_slice(&eseed[32..64]);

    let encapsulated = xwing_encapsulate(&pk, &m_seed, &eph_x_seed);
    zeroize::Zeroize::zeroize(&mut m_seed);
    zeroize::Zeroize::zeroize(&mut eph_x_seed);
    let (ct, ss_enc) = encapsulated?;

    let mut ciphertext = ct.mlkem_ct().to_vec();
    ciphertext.extend_from_slice(ct.x25519_ct());

    let ss_dec = xwing_decapsulate(&sk, &ct)?;
    Ok(XWingReferenceOutput {
        public_key: pk.to_xwing_public_bytes(),
        ciphertext,
        shared_secret_encaps: *ss_enc.as_bytes(),
        shared_secret_decaps: *ss_dec.as_bytes(),
    })
}

/// X-Wing encapsulation against a recipient public key. `m_seed` and
/// `eph_x_seed` MUST be freshly drawn from a CSPRNG by the caller.
///
/// # Errors
///
/// [`MultihopError::PqAead`] if the underlying ML-KEM encapsulation fails
/// (not reachable with valid inputs).
pub(crate) fn xwing_encapsulate(
    recipient: &XWingRecipientPublicKey,
    m_seed: &[u8; 32],
    eph_x_seed: &[u8; 32],
) -> Result<(XWingCiphertext, XWingSharedSecret), MultihopError> {
    Ok(suite::xwing_encapsulate(&recipient.0, m_seed, eph_x_seed)?)
}

/// X-Wing decapsulation with a recipient secret key.
///
/// # Errors
///
/// [`MultihopError::PqKeyLength`] if the ML-KEM ciphertext half is malformed;
/// [`MultihopError::PqAead`] if ML-KEM decapsulation fails.
pub(crate) fn xwing_decapsulate(
    secret: &XWingRecipientSecretKey,
    ct: &XWingCiphertext,
) -> Result<XWingSharedSecret, MultihopError> {
    Ok(suite::xwing_decapsulate(&secret.0, ct)?)
}

/// Assemble the exit's X-Wing recipient keypair from its EXISTING HPKE X25519
/// private key (whose public is the signed descriptor
/// `exit_x25519_multihop_pubkey`) and an ML-KEM input keying material, so the
/// combiner's `pk_X` equals the published descriptor key.
#[must_use]
pub fn derive_exit_xwing_recipient(
    x25519_privkey: &crate::WarrenKemPrivateKey,
    mlkem_ikm: &[u8],
) -> (XWingRecipientSecretKey, XWingRecipientPublicKey) {
    XWingRecipientSecretKey::pair(suite::derive_exit_xwing_recipient(
        x25519_privkey,
        mlkem_ikm,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 203 section 7.2: an encapsulation key whose 12-bit coefficient is
    /// not reduced mod q = 3329 is refused, as the TLS group refuses it. The
    /// `ml-kem` crate reduces such a coefficient on decode and reports no
    /// error, so a length check alone would seal to a different key than the
    /// one the descriptor carries.
    #[test]
    fn a_seal_key_with_a_coefficient_at_or_above_q_is_refused() {
        let (_sk, pk) = XWingRecipientSecretKey::from_ikm(b"unreduced-ikm", &[0x19u8; 32]);
        let valid = pk.mlkem768_ek_bytes();
        let pk_x = *pk.x25519_pubkey();
        assert!(XWingRecipientPublicKey::from_descriptor_bytes(&valid, &pk_x).is_ok());

        // Coefficient 0 is the low 12 bits of the first three bytes, little
        // endian: byte 0 and the low nibble of byte 1.
        for (low, high) in [(0x01u8, 0x0Du8), (0xFF, 0x0F)] {
            let mut unreduced = valid.clone();
            unreduced[0] = low;
            unreduced[1] = (unreduced[1] & 0xF0) | high;
            assert!(
                matches!(
                    XWingRecipientPublicKey::from_descriptor_bytes(&unreduced, &pk_x),
                    Err(MultihopError::PqKeyRejected {
                        field: "mlkem768_ek"
                    })
                ),
                "coefficient {:#05x} must be refused",
                u16::from(low) | (u16::from(high) << 8)
            );
        }
    }

    #[test]
    fn a_short_seal_key_is_a_length_error_naming_both_lengths() {
        let (_sk, pk) = XWingRecipientSecretKey::from_ikm(b"short-ikm", &[0x19u8; 32]);
        let short = &pk.mlkem768_ek_bytes()[1..];
        assert!(matches!(
            XWingRecipientPublicKey::from_descriptor_bytes(short, pk.x25519_pubkey()),
            Err(MultihopError::PqKeyLength {
                field: "mlkem768_ek",
                got,
                expected: XWING_MLKEM_EK_LEN,
            }) if got == XWING_MLKEM_EK_LEN - 1
        ));
    }

    #[test]
    fn exit_xwing_recipient_reuses_descriptor_x25519_and_round_trips() {
        let (x_priv, x_pub) = crate::test_support::derive_exit_keypair(&[0x5b; 32]);
        let x_pub_bytes = crate::test_support::pubkey_to_bytes(&x_pub);

        let (secret, public) = derive_exit_xwing_recipient(&x_priv, b"exit-mlkem-ikm");

        // pk_X of the X-Wing recipient MUST equal the exit's PUBLISHED descriptor
        // x25519 key: a client seals against the descriptor key and the exit
        // decapsulates with this secret.
        assert_eq!(secret.x25519_pubkey(), x_pub_bytes);
        assert_eq!(public.x25519_pubkey(), &x_pub_bytes);

        let recipient = XWingRecipientPublicKey::from_descriptor_bytes(
            &public.mlkem768_ek_bytes(),
            &x_pub_bytes,
        )
        .expect("recipient from published bytes");
        let (ct, ss_client) =
            xwing_encapsulate(&recipient, &[0x71; 32], &[0x72; 32]).expect("encaps");
        let ss_exit = xwing_decapsulate(&secret, &ct).expect("decaps");
        assert_eq!(ss_client.as_bytes(), ss_exit.as_bytes());
    }
}
