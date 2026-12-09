//! Encapsulation to a static recipient key, named by its [`KemSuite`].
//!
//! A format sealed outside the multi-hop session (a file sealed to a list of
//! recipients, for instance) takes its recipient key from here and its
//! suite from the registry, so it never names an algorithm and a new suite
//! reaches it through this module alone. The recipient key pair is
//! generated from the suite's key material (plan rule W5), which a key
//! holder derives from its seed under the suite's labels (plan rule R7,
//! `warrenguard_suite::signature::derive_kem_key_material`).
//!
//! The X-Wing suite is the draft's whole construction: key generation from
//! a 32-byte seed by `expandDecapsulationKey`, then the same encapsulation
//! and combiner the `/v2` session uses. The classical suite is the
//! session's HPKE and is not offered to a static recipient: a format that
//! needs it already has it.

use zeroize::ZeroizeOnDrop;

use crate::KemSuite;
use crate::errors::MultihopError;
use crate::xwing::{
    XWING_X25519_LEN, XWingCiphertext, XWingRecipientPublicKey, XWingRecipientSecretKey,
    xwing_decapsulate, xwing_encapsulate,
};

/// The randomness one encapsulation consumes, drawn fresh from a CSPRNG by
/// the caller for every recipient: for X-Wing, the ML-KEM message seed then
/// the X25519 ephemeral scalar, as the draft's `eseed`. A caller declares
/// `let mut seed: EncapsulationSeed = std::array::from_fn(|_| 0);` and fills
/// it from its RNG, so it never spells the length.
pub type EncapsulationSeed = [u8; 64];

/// Why a static recipient key or ciphertext is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StaticKemError {
    /// The suite is not offered for a static recipient.
    #[error("KEM suite {0:?} is not offered for a static recipient")]
    UnsupportedSuite(KemSuite),
    /// Key material of another length than the suite's.
    #[error("key material has the wrong length for its suite")]
    MaterialLength,
    /// A public key of another length than the suite's.
    #[error("public key has the wrong length for its suite")]
    PublicKeyLength,
    /// A public key of the right length that fails its suite's decoder
    /// (for ML-KEM, the FIPS 203 section 7.2 modulus check).
    #[error("public key fails its suite's decoder")]
    PublicKeyRejected,
    /// A ciphertext of another length than the suite's.
    #[error("ciphertext has the wrong length for its suite")]
    CiphertextLength,
    /// The backend refused to encapsulate (not reachable with valid inputs).
    #[error("encapsulation failed")]
    Encapsulation,
}

/// The 32-byte shared secret of one encapsulation. Zeroized on drop and
/// never printed; a caller feeds it to its key schedule.
#[derive(ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    /// The secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn require_offered(suite: KemSuite) -> Result<(), StaticKemError> {
    match suite {
        KemSuite::XWing768 => Ok(()),
        other => Err(StaticKemError::UnsupportedSuite(other)),
    }
}

/// A recipient's public key of one suite.
#[derive(Clone)]
pub struct StaticKemPublicKey {
    suite: KemSuite,
    inner: XWingRecipientPublicKey,
}

impl core::fmt::Debug for StaticKemPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StaticKemPublicKey")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl StaticKemPublicKey {
    /// Decode a public key of `suite` from its encoding (for X-Wing, the
    /// draft's `ek_M || pk_X`).
    ///
    /// # Errors
    ///
    /// [`StaticKemError::UnsupportedSuite`] for a suite not offered here,
    /// [`StaticKemError::PublicKeyLength`] for another length,
    /// [`StaticKemError::PublicKeyRejected`] for a key its decoder refuses.
    pub fn decode(suite: KemSuite, bytes: &[u8]) -> Result<Self, StaticKemError> {
        require_offered(suite)?;
        if bytes.len() != suite.public_key_len() {
            return Err(StaticKemError::PublicKeyLength);
        }
        let (ek_m, pk_x) = bytes.split_at(bytes.len() - XWING_X25519_LEN);
        let pk_x: [u8; 32] = pk_x
            .try_into()
            .map_err(|_| StaticKemError::PublicKeyLength)?;
        let inner =
            XWingRecipientPublicKey::from_descriptor_bytes(ek_m, &pk_x).map_err(|e| match e {
                MultihopError::PqKeyRejected { .. } => StaticKemError::PublicKeyRejected,
                _ => StaticKemError::PublicKeyLength,
            })?;
        Ok(Self { suite, inner })
    }

    /// The suite.
    #[must_use]
    pub const fn suite(&self) -> KemSuite {
        self.suite
    }

    /// The encoding [`Self::decode`] reads.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_xwing_public_bytes()
    }

    /// Encapsulate a fresh shared secret to this recipient. Returns the
    /// ciphertext, of the suite's `ciphertext_len`, and the sender's copy of
    /// the secret.
    ///
    /// # Errors
    ///
    /// [`StaticKemError::Encapsulation`] if the backend refuses (not
    /// reachable with a decoded key).
    pub fn encapsulate(
        &self,
        seed: &EncapsulationSeed,
    ) -> Result<(Vec<u8>, SharedSecret), StaticKemError> {
        let (m_seed, eph_x_seed) = seed.split_at(seed.len() - XWING_X25519_LEN);
        let m_seed: &[u8; 32] = m_seed
            .try_into()
            .map_err(|_| StaticKemError::Encapsulation)?;
        let eph_x_seed: &[u8; 32] = eph_x_seed
            .try_into()
            .map_err(|_| StaticKemError::Encapsulation)?;
        let (ct, ss) = xwing_encapsulate(&self.inner, m_seed, eph_x_seed)
            .map_err(|_| StaticKemError::Encapsulation)?;
        let mut ciphertext = ct.mlkem_ct().to_vec();
        ciphertext.extend_from_slice(ct.x25519_ct());
        Ok((ciphertext, SharedSecret(*ss.as_bytes())))
    }
}

/// A recipient's secret key of one suite. Zeroized on drop by its backend,
/// never printed.
pub struct StaticKemSecretKey {
    suite: KemSuite,
    inner: XWingRecipientSecretKey,
    public: StaticKemPublicKey,
}

impl core::fmt::Debug for StaticKemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StaticKemSecretKey")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl StaticKemSecretKey {
    /// The key pair the suite generates from `material` (plan rule W5).
    ///
    /// # Errors
    ///
    /// [`StaticKemError::UnsupportedSuite`] for a suite not offered here,
    /// [`StaticKemError::MaterialLength`] for material of another length.
    pub fn from_key_material(suite: KemSuite, material: &[u8]) -> Result<Self, StaticKemError> {
        require_offered(suite)?;
        let seed: &[u8; 32] = material
            .try_into()
            .map_err(|_| StaticKemError::MaterialLength)?;
        let (inner, public) = XWingRecipientSecretKey::derive_from_xwing_seed(seed);
        Ok(Self {
            suite,
            inner,
            public: StaticKemPublicKey {
                suite,
                inner: public,
            },
        })
    }

    /// The suite.
    #[must_use]
    pub const fn suite(&self) -> KemSuite {
        self.suite
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &StaticKemPublicKey {
        &self.public
    }

    /// Recover the shared secret of `ciphertext`. A ciphertext made for
    /// another recipient yields an unrelated secret (ML-KEM rejects
    /// implicitly), so the caller authenticates what the secret opens.
    ///
    /// # Errors
    ///
    /// [`StaticKemError::CiphertextLength`] for another length.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, StaticKemError> {
        if ciphertext.len() != self.suite.ciphertext_len() {
            return Err(StaticKemError::CiphertextLength);
        }
        let (ct_m, ct_x) = ciphertext.split_at(ciphertext.len() - XWING_X25519_LEN);
        let ct_x: [u8; 32] = ct_x
            .try_into()
            .map_err(|_| StaticKemError::CiphertextLength)?;
        let ct = XWingCiphertext::from_wire_parts(ct_m, ct_x)
            .map_err(|_| StaticKemError::CiphertextLength)?;
        let ss =
            xwing_decapsulate(&self.inner, &ct).map_err(|_| StaticKemError::CiphertextLength)?;
        Ok(SharedSecret(*ss.as_bytes()))
    }
}
