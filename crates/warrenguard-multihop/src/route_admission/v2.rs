//! Route admission `v2`: the seals of the parent module under the
//! post-quantum seal suite.
//!
//! Same objects, same associated data, same derived identifiers; only the
//! seal changes. A blob is
//!
//! ```text
//! suite (u16 BE) || key_id (u8) || KEM ciphertext || ChaCha20-Poly1305(s) || tag
//! ```
//!
//! with the suite's ciphertext length taken from the registry, so the blob
//! names its suite (rule R12) and an opener reads every length from it. The
//! only suite a `v2` blob may carry today is [`ROUTE_ADMISSION_V2_SUITE`], the
//! one the multi-hop `/v2` seal uses: X-Wing, then
//! `key = HKDF-SHA256(salt = "", ikm = shared secret, info = use label)` and
//! ChaCha20-Poly1305 under a zero nonce (the key seals one message), with the
//! associated data `label || bound value` of `v1`.
//!
//! The control plane's key pair comes from its signing key as in `v1`, under
//! the `v2` label: `seed = HKDF-SHA256(salt = "", ikm = signing secret,
//! info = "warren/route-kem/v2" || key_id)`, then the X-Wing key generation
//! from a 32-byte seed. Every byte is pinned by
//! `vectors/route_admission_v2.json`.
//!
//! The wire type decodes on every build, so an exit without the `pq-hpke`
//! feature still parses (and forwards) a `v2` blob it can never open itself.

use serde::{Deserialize, Serialize};
use warrenguard_suite::KemSuite;

use super::{ROUTE_ANCHOR_SECRET_LEN, RouteSealError};

/// The seal suite of route admission `v2`.
pub const ROUTE_ADMISSION_V2_SUITE: KemSuite = KemSuite::XWing768;

/// HKDF info prefix of the `v2` route KEM key derivation; the key id byte
/// follows.
pub const ROUTE_KEM_INFO_V2: &[u8] = b"warren/route-kem/v2";

/// Label (KDF info, and associated-data prefix) of the `v2` anchor
/// registration seal.
pub const ROUTE_ANCHOR_INFO_V2: &[u8] = b"warren/route-anchor/v2";

/// Label (KDF info, and associated-data prefix) of the `v2` route locator
/// seal.
pub const ROUTE_LOCATOR_INFO_V2: &[u8] = b"warren/route-locator/v2";

/// Length of the blob header: the suite id and the key id.
const HEADER_LEN: usize = 3;

/// Length of the sealed secret: 32 bytes and the 16-byte tag.
const SEALED_SECRET_LEN: usize = ROUTE_ANCHOR_SECRET_LEN + 16;

/// Length of a `v2` blob sealed under `suite`.
#[must_use]
pub const fn sealed_to_api_v2_len(suite: KemSuite) -> usize {
    HEADER_LEN + suite.ciphertext_len() + SEALED_SECRET_LEN
}

/// A route secret sealed to the control plane's post-quantum route KEM key.
/// Each blob is unique to one seal, so its `Debug` names the suite and the
/// key id only.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedToApiV2(Vec<u8>);

impl SealedToApiV2 {
    /// Parse wire bytes.
    ///
    /// # Errors
    ///
    /// [`RouteSealError::UnsupportedSuite`] for a suite id that is not
    /// [`ROUTE_ADMISSION_V2_SUITE`] (unknown ones included, rule R18), and
    /// [`RouteSealError::Malformed`] for a length that is not the suite's.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, RouteSealError> {
        let suite_id = bytes
            .get(..2)
            .map(|id| u16::from_be_bytes([id[0], id[1]]))
            .ok_or(RouteSealError::Malformed)?;
        let suite = KemSuite::try_from(suite_id).map_err(|_| RouteSealError::UnsupportedSuite)?;
        if suite != ROUTE_ADMISSION_V2_SUITE {
            return Err(RouteSealError::UnsupportedSuite);
        }
        if bytes.len() != sealed_to_api_v2_len(suite) {
            return Err(RouteSealError::Malformed);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// The wire bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The suite the blob was sealed under.
    #[must_use]
    pub fn suite(&self) -> KemSuite {
        // Checked at construction.
        ROUTE_ADMISSION_V2_SUITE
    }

    /// The route KEM key id the blob was sealed to.
    #[must_use]
    pub fn key_id(&self) -> u8 {
        self.0[2]
    }

    #[cfg(feature = "pq-hpke")]
    fn kem_ciphertext(&self) -> &[u8] {
        &self.0[HEADER_LEN..HEADER_LEN + self.suite().ciphertext_len()]
    }

    #[cfg(feature = "pq-hpke")]
    fn sealed_secret(&self) -> &[u8] {
        &self.0[HEADER_LEN + self.suite().ciphertext_len()..]
    }
}

impl core::fmt::Debug for SealedToApiV2 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedToApiV2")
            .field("suite", &self.suite())
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl Serialize for SealedToApiV2 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SealedToApiV2 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BlobVisitor;
        impl serde::de::Visitor<'_> for BlobVisitor {
            type Value = SealedToApiV2;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a v2 sealed-to-api blob")
            }

            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
                SealedToApiV2::from_slice(bytes)
                    .map_err(|_| E::invalid_value(serde::de::Unexpected::Bytes(&[]), &self))
            }
        }
        deserializer.deserialize_bytes(BlobVisitor)
    }
}

/// A sealed route blob of either version, as an exit hands it to its
/// control plane. The exit never opens one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RouteBlob {
    /// The frozen `v1` seal.
    V1(super::SealedToApi),
    /// The post-quantum `v2` seal.
    V2(SealedToApiV2),
}

impl RouteBlob {
    /// The route admission version of the blob.
    #[must_use]
    pub fn version(&self) -> u32 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) => 2,
        }
    }

    /// The wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::V1(blob) => blob.to_bytes().to_vec(),
            Self::V2(blob) => blob.as_bytes().to_vec(),
        }
    }

    /// Parse wire bytes: exactly [`super::SEALED_TO_API_LEN`] bytes is the
    /// frozen `v1` blob, which carries no suite id; anything else must be a
    /// `v2` blob naming its suite.
    ///
    /// # Errors
    ///
    /// The [`RouteSealError`] of [`SealedToApiV2::from_slice`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self, RouteSealError> {
        if let Some(v1) = super::SealedToApi::from_slice(bytes) {
            return Ok(Self::V1(v1));
        }
        SealedToApiV2::from_slice(bytes).map(Self::V2)
    }
}

/// The control plane's route KEM public key a client seals to, of either
/// route admission version. The version of the key is the version of every
/// blob sealed to it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteKem {
    /// The frozen `v1` key (HPKE X25519).
    V1(super::RouteKemPublicKey),
    /// The post-quantum `v2` key (X-Wing), boxed: it is forty times the
    /// size of the `v1` key.
    #[cfg(feature = "pq-hpke")]
    V2(Box<RouteKemPublicKeyV2>),
}

impl RouteKem {
    /// The route admission version of the key.
    #[must_use]
    pub fn version(&self) -> u32 {
        match self {
            Self::V1(_) => 1,
            #[cfg(feature = "pq-hpke")]
            Self::V2(_) => 2,
        }
    }

    /// Seal `secret` as an anchor registration bound to `serial`.
    ///
    /// # Errors
    ///
    /// The [`RouteSealError`] of the version's seal.
    pub fn seal_anchor(
        &self,
        secret: &super::RouteAnchorSecret,
        serial: &[u8; super::ROUTE_TOKEN_SERIAL_LEN],
    ) -> Result<RouteBlob, RouteSealError> {
        match self {
            Self::V1(kem) => super::seal_route_anchor(kem, secret, serial).map(RouteBlob::V1),
            #[cfg(feature = "pq-hpke")]
            Self::V2(kem) => seal_route_anchor_v2(kem, secret, serial).map(RouteBlob::V2),
        }
    }

    /// Seal `secret` as a route locator for the exit whose id is `exit_id`.
    ///
    /// # Errors
    ///
    /// The [`RouteSealError`] of the version's seal.
    pub fn seal_locator(
        &self,
        secret: &super::RouteAnchorSecret,
        exit_id: &crate::session::ExitId,
    ) -> Result<RouteBlob, RouteSealError> {
        match self {
            Self::V1(kem) => super::seal_route_locator(kem, secret, exit_id).map(RouteBlob::V1),
            #[cfg(feature = "pq-hpke")]
            Self::V2(kem) => seal_route_locator_v2(kem, secret, exit_id).map(RouteBlob::V2),
        }
    }
}

impl From<super::RouteKemPublicKey> for RouteKem {
    fn from(kem: super::RouteKemPublicKey) -> Self {
        Self::V1(kem)
    }
}

#[cfg(feature = "pq-hpke")]
impl From<RouteKemPublicKeyV2> for RouteKem {
    fn from(kem: RouteKemPublicKeyV2) -> Self {
        Self::V2(Box::new(kem))
    }
}

#[cfg(feature = "pq-hpke")]
pub use crypto::*;

#[cfg(feature = "pq-hpke")]
mod crypto {
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
    use hkdf::Hkdf;
    use rand_core::RngCore;
    use sha2::Sha256;
    use zeroize::Zeroizing;

    use super::{
        HEADER_LEN, ROUTE_ADMISSION_V2_SUITE, ROUTE_ANCHOR_INFO_V2, ROUTE_KEM_INFO_V2,
        ROUTE_LOCATOR_INFO_V2, SEALED_SECRET_LEN, SealedToApiV2, sealed_to_api_v2_len,
    };
    use crate::route_admission::{
        ROUTE_ANCHOR_SECRET_LEN, ROUTE_TOKEN_SERIAL_LEN, RouteAnchorSecret, RouteSealError, aad,
    };
    use crate::session::ExitId;
    use crate::xwing::{
        XWING_MLKEM_CT_LEN, XWING_MLKEM_EK_LEN, XWING_X25519_LEN, XWingCiphertext,
        XWingRecipientPublicKey, XWingRecipientSecretKey, xwing_decapsulate, xwing_encapsulate,
    };

    const NONCE_ZERO: [u8; 12] = [0u8; 12];

    /// Length of the API signing key secret the route KEM key derives from.
    const SIGNING_SECRET_LEN: usize = 32;

    /// Length of the shared secret the KEM yields, and of the AEAD key
    /// derived from it.
    const SHARED_SECRET_LEN: usize = 32;

    /// Length of each encapsulation seed a reproducible seal takes.
    const SEAL_SEED_LEN: usize = 32;

    /// The control plane's published post-quantum route KEM public key, with
    /// its key id.
    #[derive(Clone)]
    pub struct RouteKemPublicKeyV2 {
        key_id: u8,
        pk: XWingRecipientPublicKey,
    }

    impl RouteKemPublicKeyV2 {
        /// Validate a published key: a non-reserved key id and a public key
        /// of the suite's length (`ML-KEM encapsulation key || X25519 key`).
        ///
        /// # Errors
        ///
        /// [`RouteSealError::ReservedKeyId`] for key id `0`,
        /// [`RouteSealError::InvalidPublicKey`] for a key of another length,
        /// or whose post-quantum half fails its decoder (FIPS 203 section
        /// 7.2).
        pub fn new(key_id: u8, bytes: &[u8]) -> Result<Self, RouteSealError> {
            if key_id == 0 {
                return Err(RouteSealError::ReservedKeyId);
            }
            if bytes.len() != ROUTE_ADMISSION_V2_SUITE.public_key_len() {
                return Err(RouteSealError::InvalidPublicKey);
            }
            let (lattice_half, classical_half) = bytes.split_at(XWING_MLKEM_EK_LEN);
            let classical_half: [u8; XWING_X25519_LEN] = classical_half
                .try_into()
                .map_err(|_| RouteSealError::InvalidPublicKey)?;
            let pk = XWingRecipientPublicKey::from_descriptor_bytes(lattice_half, &classical_half)
                .map_err(|_| RouteSealError::InvalidPublicKey)?;
            Ok(Self { key_id, pk })
        }

        /// The key id blobs sealed to this key carry.
        #[must_use]
        pub fn key_id(&self) -> u8 {
            self.key_id
        }

        /// The public key bytes, `ML-KEM encapsulation key || X25519 key`.
        #[must_use]
        pub fn to_bytes(&self) -> Vec<u8> {
            self.pk.to_xwing_public_bytes()
        }
    }

    impl PartialEq for RouteKemPublicKeyV2 {
        fn eq(&self, other: &Self) -> bool {
            self.key_id == other.key_id && self.to_bytes() == other.to_bytes()
        }
    }

    impl Eq for RouteKemPublicKeyV2 {}

    impl core::fmt::Debug for RouteKemPublicKeyV2 {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("RouteKemPublicKeyV2")
                .field("key_id", &self.key_id)
                .finish_non_exhaustive()
        }
    }

    /// The control plane's post-quantum route KEM secret key, derived in
    /// process from its signing key and never stored.
    pub struct RouteKemSecretKeyV2 {
        key_id: u8,
        sk: XWingRecipientSecretKey,
        public: RouteKemPublicKeyV2,
    }

    impl RouteKemSecretKeyV2 {
        /// The X-Wing key pair of the 32-byte seed
        /// `HKDF-SHA256(salt = "", ikm = signing_secret,
        /// info = "warren/route-kem/v2" || key_id)`.
        ///
        /// # Errors
        ///
        /// [`RouteSealError::ReservedKeyId`] for key id `0`.
        pub fn derive(
            signing_secret: &[u8; SIGNING_SECRET_LEN],
            key_id: u8,
        ) -> Result<Self, RouteSealError> {
            if key_id == 0 {
                return Err(RouteSealError::ReservedKeyId);
            }
            let mut info = Vec::with_capacity(ROUTE_KEM_INFO_V2.len() + 1);
            info.extend_from_slice(ROUTE_KEM_INFO_V2);
            info.push(key_id);
            let mut seed = Zeroizing::new([0u8; 32]);
            Hkdf::<Sha256>::new(Some(&[]), signing_secret)
                .expand(&info, &mut seed[..])
                .map_err(|_| RouteSealError::Seal)?;
            let (sk, pk) = XWingRecipientSecretKey::derive_from_xwing_seed(&seed);
            Ok(Self {
                key_id,
                sk,
                public: RouteKemPublicKeyV2 { key_id, pk },
            })
        }

        /// The public half to publish.
        #[must_use]
        pub fn public_key(&self) -> &RouteKemPublicKeyV2 {
            &self.public
        }

        /// Open an anchor registration sealed for the main session admitted
        /// on `serial`.
        ///
        /// # Errors
        ///
        /// [`RouteSealError::UnknownKeyId`] or [`RouteSealError::Open`].
        pub fn open_anchor(
            &self,
            blob: &SealedToApiV2,
            serial: &[u8; ROUTE_TOKEN_SERIAL_LEN],
        ) -> Result<RouteAnchorSecret, RouteSealError> {
            self.open(blob, ROUTE_ANCHOR_INFO_V2, serial)
        }

        /// Open a route locator presented by the exit whose id is `exit_id`,
        /// taken from the presenting exit's authenticated identity.
        ///
        /// # Errors
        ///
        /// [`RouteSealError::UnknownKeyId`] or [`RouteSealError::Open`].
        pub fn open_locator(
            &self,
            blob: &SealedToApiV2,
            exit_id: &ExitId,
        ) -> Result<RouteAnchorSecret, RouteSealError> {
            self.open(blob, ROUTE_LOCATOR_INFO_V2, exit_id.as_bytes())
        }

        fn open(
            &self,
            blob: &SealedToApiV2,
            label: &[u8],
            bound: &[u8],
        ) -> Result<RouteAnchorSecret, RouteSealError> {
            if blob.key_id() != self.key_id {
                return Err(RouteSealError::UnknownKeyId);
            }
            let (ct_m, ct_x) = blob.kem_ciphertext().split_at(XWING_MLKEM_CT_LEN);
            let ct_x: [u8; XWING_X25519_LEN] = ct_x.try_into().map_err(|_| RouteSealError::Open)?;
            let ct =
                XWingCiphertext::from_wire_parts(ct_m, ct_x).map_err(|_| RouteSealError::Open)?;
            let ss = xwing_decapsulate(&self.sk, &ct).map_err(|_| RouteSealError::Open)?;
            let cipher = cipher(ss.as_bytes(), label)?;
            let sealed = blob.sealed_secret();
            let (body, tag) = sealed.split_at(ROUTE_ANCHOR_SECRET_LEN);
            let mut secret = Zeroizing::new([0u8; ROUTE_ANCHOR_SECRET_LEN]);
            secret.copy_from_slice(body);
            cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&NONCE_ZERO),
                    &aad(label, bound),
                    &mut secret[..],
                    Tag::from_slice(tag),
                )
                .map_err(|_| RouteSealError::Open)?;
            Ok(RouteAnchorSecret(secret))
        }
    }

    impl core::fmt::Debug for RouteKemSecretKeyV2 {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("RouteKemSecretKeyV2")
                .field("key_id", &self.key_id)
                .finish_non_exhaustive()
        }
    }

    fn cipher(
        shared_secret: &[u8; SHARED_SECRET_LEN],
        label: &[u8],
    ) -> Result<ChaCha20Poly1305, RouteSealError> {
        let mut key = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        Hkdf::<Sha256>::new(Some(&[]), shared_secret)
            .expand(label, &mut key[..])
            .map_err(|_| RouteSealError::Seal)?;
        Ok(ChaCha20Poly1305::new(Key::from_slice(&key[..])))
    }

    fn seal_with_seeds(
        kem: &RouteKemPublicKeyV2,
        label: &[u8],
        bound: &[u8],
        secret: &RouteAnchorSecret,
        m_seed: &[u8; SEAL_SEED_LEN],
        eph_x_seed: &[u8; SEAL_SEED_LEN],
    ) -> Result<SealedToApiV2, RouteSealError> {
        let (ct, ss) =
            xwing_encapsulate(&kem.pk, m_seed, eph_x_seed).map_err(|_| RouteSealError::Seal)?;
        let mut body = Zeroizing::new(*secret.0);
        let tag = cipher(ss.as_bytes(), label)?
            .encrypt_in_place_detached(
                Nonce::from_slice(&NONCE_ZERO),
                &aad(label, bound),
                &mut body[..],
            )
            .map_err(|_| RouteSealError::Seal)?;
        let mut out = Vec::with_capacity(sealed_to_api_v2_len(ROUTE_ADMISSION_V2_SUITE));
        out.extend_from_slice(&ROUTE_ADMISSION_V2_SUITE.id().to_be_bytes());
        out.push(kem.key_id);
        out.extend_from_slice(ct.mlkem_ct());
        out.extend_from_slice(ct.x25519_ct());
        out.extend_from_slice(&body[..]);
        out.extend_from_slice(&tag);
        debug_assert_eq!(out.len(), HEADER_LEN + ct_len() + SEALED_SECRET_LEN);
        Ok(SealedToApiV2(out))
    }

    const fn ct_len() -> usize {
        ROUTE_ADMISSION_V2_SUITE.ciphertext_len()
    }

    fn seal_fresh(
        kem: &RouteKemPublicKeyV2,
        label: &[u8],
        bound: &[u8],
        secret: &RouteAnchorSecret,
    ) -> Result<SealedToApiV2, RouteSealError> {
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let mut m_seed = Zeroizing::new([0u8; 32]);
        let mut eph_x_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut m_seed[..]);
        rng.fill_bytes(&mut eph_x_seed[..]);
        seal_with_seeds(kem, label, bound, secret, &m_seed, &eph_x_seed)
    }

    /// Seal `secret` as the `v2` anchor registration of the main session
    /// admitted on the token whose serial is `serial`.
    ///
    /// # Errors
    ///
    /// [`RouteSealError::Seal`] when the encapsulation fails.
    pub fn seal_route_anchor_v2(
        kem: &RouteKemPublicKeyV2,
        secret: &RouteAnchorSecret,
        serial: &[u8; ROUTE_TOKEN_SERIAL_LEN],
    ) -> Result<SealedToApiV2, RouteSealError> {
        seal_fresh(kem, ROUTE_ANCHOR_INFO_V2, serial, secret)
    }

    /// Seal `secret` as a `v2` route locator for the exit whose id is
    /// `exit_id`. Fresh encapsulation randomness per call, so two locators
    /// share no byte.
    ///
    /// # Errors
    ///
    /// [`RouteSealError::Seal`] when the encapsulation fails.
    pub fn seal_route_locator_v2(
        kem: &RouteKemPublicKeyV2,
        secret: &RouteAnchorSecret,
        exit_id: &ExitId,
    ) -> Result<SealedToApiV2, RouteSealError> {
        seal_fresh(kem, ROUTE_LOCATOR_INFO_V2, exit_id.as_bytes(), secret)
    }

    /// Seal with fixed encapsulation randomness (the ML-KEM message seed and
    /// the X25519 ephemeral scalar), for the golden vectors only: a
    /// production seal draws both fresh. `anchor` picks the anchor label and
    /// `bound` must then be a serial, otherwise the locator label and an
    /// exit id.
    #[doc(hidden)]
    pub fn seal_route_v2_with_seeds(
        kem: &RouteKemPublicKeyV2,
        secret: &RouteAnchorSecret,
        anchor: bool,
        bound: &[u8],
        m_seed: &[u8; SEAL_SEED_LEN],
        eph_x_seed: &[u8; SEAL_SEED_LEN],
    ) -> Result<SealedToApiV2, RouteSealError> {
        let label = if anchor {
            ROUTE_ANCHOR_INFO_V2
        } else {
            ROUTE_LOCATOR_INFO_V2
        };
        seal_with_seeds(kem, label, bound, secret, m_seed, eph_x_seed)
    }
}

#[cfg(all(test, feature = "pq-hpke"))]
mod tests {
    use super::*;
    use crate::route_admission::RouteAnchorSecret;
    use crate::session::ExitId;

    fn key() -> RouteKemSecretKeyV2 {
        RouteKemSecretKeyV2::derive(&[0x71; 32], 1).expect("derives")
    }

    #[test]
    fn an_anchor_opens_bound_to_its_serial_only() {
        let kem = key();
        let secret = RouteAnchorSecret::from_bytes([0x3c; 32]);
        let blob = seal_route_anchor_v2(kem.public_key(), &secret, &[0x5e; 32]).expect("seals");
        assert_eq!(
            blob.as_bytes().len(),
            sealed_to_api_v2_len(ROUTE_ADMISSION_V2_SUITE)
        );
        let opened = kem.open_anchor(&blob, &[0x5e; 32]).expect("opens");
        assert_eq!(opened.anchor_ref(), secret.anchor_ref());
        assert_eq!(
            kem.open_anchor(&blob, &[0x5f; 32]).err(),
            Some(RouteSealError::Open)
        );
        assert_eq!(
            kem.open_locator(&blob, &ExitId::from_bytes([0x5e; 16]))
                .err(),
            Some(RouteSealError::Open),
            "an anchor blob is never a locator"
        );
    }

    #[test]
    fn a_locator_opens_for_its_exit_only_and_two_locators_share_no_byte() {
        let kem = key();
        let secret = RouteAnchorSecret::from_bytes([0x3c; 32]);
        let exit = ExitId::from_bytes([0xa2; 16]);
        let first = seal_route_locator_v2(kem.public_key(), &secret, &exit).expect("seals");
        let second = seal_route_locator_v2(kem.public_key(), &secret, &exit).expect("seals");
        assert_ne!(
            first.as_bytes()[3..],
            second.as_bytes()[3..],
            "fresh randomness per seal: only the suite and key id repeat"
        );
        assert!(kem.open_locator(&first, &exit).is_ok());
        assert_eq!(
            kem.open_locator(&first, &ExitId::from_bytes([0xa3; 16]))
                .err(),
            Some(RouteSealError::Open)
        );
    }

    #[test]
    fn a_blob_sealed_to_another_key_id_is_refused_as_unknown() {
        let current = key();
        let next = RouteKemSecretKeyV2::derive(&[0x71; 32], 2).expect("derives");
        let blob = seal_route_anchor_v2(
            next.public_key(),
            &RouteAnchorSecret::from_bytes([1; 32]),
            &[2; 32],
        )
        .expect("seals");
        assert_eq!(
            current.open_anchor(&blob, &[2; 32]).err(),
            Some(RouteSealError::UnknownKeyId)
        );
    }

    #[test]
    fn a_published_key_round_trips_and_a_wrong_length_is_refused() {
        let kem = key();
        let bytes = kem.public_key().to_bytes();
        assert_eq!(bytes.len(), ROUTE_ADMISSION_V2_SUITE.public_key_len());
        assert_eq!(
            RouteKemPublicKeyV2::new(1, &bytes).expect("parses"),
            *kem.public_key()
        );
        assert_eq!(
            RouteKemPublicKeyV2::new(1, &bytes[1..]).err(),
            Some(RouteSealError::InvalidPublicKey)
        );
        assert_eq!(
            RouteKemPublicKeyV2::new(0, &bytes).err(),
            Some(RouteSealError::ReservedKeyId)
        );
    }

    #[test]
    fn a_published_key_whose_post_quantum_half_fails_its_decoder_is_refused() {
        let mut bytes = key().public_key().to_bytes();
        // Coefficient 0 of the post-quantum half set to q = 3329.
        bytes[0] = 0x01;
        bytes[1] = (bytes[1] & 0xF0) | 0x0D;
        assert_eq!(
            RouteKemPublicKeyV2::new(1, &bytes).err(),
            Some(RouteSealError::InvalidPublicKey)
        );
    }

    #[test]
    fn a_blob_naming_another_suite_or_length_is_refused_and_a_v1_length_reads_as_v1() {
        let kem = key();
        let blob = seal_route_anchor_v2(
            kem.public_key(),
            &RouteAnchorSecret::from_bytes([1; 32]),
            &[2; 32],
        )
        .expect("seals");
        let mut classical = blob.as_bytes().to_vec();
        classical[..2].copy_from_slice(&KemSuite::Dhkem.id().to_be_bytes());
        assert_eq!(
            SealedToApiV2::from_slice(&classical).err(),
            Some(RouteSealError::UnsupportedSuite)
        );
        let mut unknown = blob.as_bytes().to_vec();
        unknown[..2].copy_from_slice(&0x7777u16.to_be_bytes());
        assert_eq!(
            SealedToApiV2::from_slice(&unknown).err(),
            Some(RouteSealError::UnsupportedSuite)
        );
        assert_eq!(
            SealedToApiV2::from_slice(&blob.as_bytes()[..blob.as_bytes().len() - 1]).err(),
            Some(RouteSealError::Malformed)
        );
        assert!(matches!(
            RouteBlob::from_slice(&[1; crate::SEALED_TO_API_LEN]),
            Ok(RouteBlob::V1(_))
        ));
        assert_eq!(
            RouteBlob::from_slice(blob.as_bytes()),
            Ok(RouteBlob::V2(blob.clone()))
        );
    }

    #[test]
    fn a_blob_survives_postcard_as_a_length_prefixed_byte_string() {
        let kem = key();
        let blob = seal_route_anchor_v2(
            kem.public_key(),
            &RouteAnchorSecret::from_bytes([1; 32]),
            &[2; 32],
        )
        .expect("seals");
        let wire = postcard::to_stdvec(&blob).expect("encodes");
        assert_eq!(
            wire.len(),
            2 + blob.as_bytes().len(),
            "varint length, then the bytes"
        );
        assert_eq!(
            postcard::from_bytes::<SealedToApiV2>(&wire).expect("decodes"),
            blob
        );
    }
}
