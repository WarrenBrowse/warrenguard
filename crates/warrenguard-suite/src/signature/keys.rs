//! Keys by role: a key holder's seed, the keys it derives, and the one
//! decoder per public key type.
//!
//! Plan rule R7: every key holder has one 32-byte seed, and each key is
//! `HKDF-SHA256` over it, fed to the algorithm's deterministic key
//! generation. The salt is `"warren/<class>/v1"` and the info
//! `"warren/<class>/<text id>/v1"`, or `"warren/<class>/anchor/<text id>/v1"`
//! for a key that signs successions only; the output is the registry's
//! [`SigAlg::key_material_len`]. For the class `identity` (a wallet seed)
//! this is the salt and the two labels of the plan's account key table
//! (section 4.3); those account vectors stay a draft until decision D15. The
//! legacy Ed25519 key keeps its own frozen derivation in
//! `warrenguard-identity` and is never derived here.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::backend::{SLH_DSA, SlhDsaBackend, SlhDsaVariant};
use super::composite::Combination;
use super::ed25519;
use crate::{KemSuite, SigAlg};

/// Why a key cannot be derived, decoded or used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The suite's key is not derived by the labelled rule.
    #[error("this signature suite's key is not derived from a key holder seed")]
    NotDerivable,
    /// A class label is empty or holds a character outside `[a-z0-9_]`.
    #[error("a key class label is empty or not lowercase ASCII with underscores")]
    BadClass,
    /// Key material of the wrong length.
    #[error("key material has the wrong length for its suite")]
    MaterialLength,
    /// A public key its suite's decoder refuses.
    #[error("public key refused by its suite's decoder")]
    BadPublicKey,
    /// The backend produced no signature (it cannot for valid inputs).
    #[error("the signature backend produced no signature")]
    SignFailed,
    /// A seed's text form is not exactly 64 hex digits.
    #[error("a key holder seed is not 64 hex digits")]
    BadSeed,
}

/// The fresh random bytes one signature is hedged with (see
/// [`SigningKey::sign`]). A caller fills a `Hedge::default()` from its RNG,
/// so it never spells the length.
pub type Hedge = [u8; 32];

/// The class of a key holder, the first component of its derivation labels
/// (`root`, `operational`, `release`, `identity`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyClass(&'static str);

impl KeyClass {
    /// The class of an account's keys, derived from its wallet seed.
    pub const IDENTITY: Self = Self("identity");

    /// The class of a wclaude member's seal key, derived from the 32-byte
    /// secret of the account the member's whitelist entry names. Its own
    /// class, so the seal key is unrelated to any key the same account
    /// derives for another role (plan rule R16).
    pub const WCLAUDE_MEMBER: Self = Self("wclaude_member");

    /// A class from its label.
    ///
    /// # Errors
    ///
    /// [`KeyError::BadClass`] for an empty label or one holding a character
    /// outside `[a-z0-9_]`.
    pub fn new(label: &'static str) -> Result<Self, KeyError> {
        let valid = !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if valid {
            Ok(Self(label))
        } else {
            Err(KeyError::BadClass)
        }
    }

    /// The label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        self.0
    }
}

/// What a key signs for its holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyPurpose {
    /// The holder's documents, and its succession statements.
    Objects,
    /// Succession statements only: a hash-based anchor key.
    SuccessionOnly,
}

impl KeyPurpose {
    /// The byte a succession statement carries.
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::Objects => 0,
            Self::SuccessionOnly => 1,
        }
    }

    /// The purpose of a wire byte, `None` for an unknown one.
    #[must_use]
    pub const fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Objects),
            1 => Some(Self::SuccessionOnly),
            _ => None,
        }
    }

    /// The stable text id.
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Objects => "objects",
            Self::SuccessionOnly => "succession_only",
        }
    }
}

/// A key holder's 32-byte seed. Zeroized on drop, never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HolderSeed([u8; 32]);

impl HolderSeed {
    /// Wrap a seed.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// A seed from its file form: 64 hex digits, surrounding whitespace
    /// ignored. The holder of a seed file reads it with this, so no caller
    /// spells the seed length or keeps an unwiped copy.
    ///
    /// # Errors
    ///
    /// [`KeyError::BadSeed`] for any other text.
    pub fn from_hex(text: &str) -> Result<Self, KeyError> {
        let mut seed = Self([0; 32]);
        hex::decode_to_slice(text.trim(), &mut seed.0).map_err(|_| KeyError::BadSeed)?;
        Ok(seed)
    }
}

impl core::fmt::Debug for HolderSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HolderSeed(..)")
    }
}

/// The derivation labels of plan rule R7: `(salt, info)`.
#[must_use]
pub fn derivation_labels(class: KeyClass, alg: SigAlg, purpose: KeyPurpose) -> (String, String) {
    let salt = format!("warren/{}/v1", class.label());
    let info = match purpose {
        KeyPurpose::Objects => format!("warren/{}/{}/v1", class.label(), alg.text_id()),
        KeyPurpose::SuccessionOnly => {
            format!("warren/{}/anchor/{}/v1", class.label(), alg.text_id())
        }
    };
    (salt, info)
}

/// The derivation labels of a recipient key of the seal suite `suite`
/// (plan rule R7): `(salt, info)`, the info naming the suite by its text id.
#[must_use]
pub fn kem_derivation_labels(class: KeyClass, suite: KemSuite) -> (String, String) {
    (
        format!("warren/{}/v1", class.label()),
        format!("warren/{}/{}/v1", class.label(), suite.text_id()),
    )
}

/// The key material of a key holder's recipient key of `suite`:
/// `HKDF-SHA256` over its seed under [`kem_derivation_labels`], of the
/// suite's [`KemSuite::key_material_len`], which the suite's deterministic
/// key generation reads (plan rule W5). The owner of the suite's backend
/// turns it into a key pair.
///
/// # Errors
///
/// [`KeyError::MaterialLength`] if the suite asks more bytes than HKDF
/// gives (it never does for a registered suite).
pub fn derive_kem_key_material(
    seed: &HolderSeed,
    class: KeyClass,
    suite: KemSuite,
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let (salt, info) = kem_derivation_labels(class, suite);
    let mut material = Zeroizing::new(vec![0u8; suite.key_material_len()]);
    Hkdf::<Sha256>::new(Some(salt.as_bytes()), &seed.0)
        .expand(info.as_bytes(), &mut material)
        .map_err(|_| KeyError::MaterialLength)?;
    Ok(material)
}

/// The first 8 bytes of `SHA-256("warren/key-id/v1" || alg || public key)`
/// (plan rule R3): a signer is named by it, never by a signature. It names
/// a key as well as the key does, so its `Debug` prints no byte of it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(pub [u8; 8]);

impl core::fmt::Debug for KeyId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyId(..)")
    }
}

impl KeyId {
    /// The key id of a public key of `alg`.
    #[must_use]
    pub fn of(alg: SigAlg, public_key: &[u8]) -> Self {
        let digest = Sha256::new()
            .chain_update(b"warren/key-id/v1")
            .chain_update(alg.id().to_be_bytes())
            .chain_update(public_key)
            .finalize();
        let mut id = [0u8; 8];
        id.copy_from_slice(&digest[..8]);
        Self(id)
    }
}

const fn slh_variant(alg: SigAlg) -> Option<SlhDsaVariant> {
    match alg {
        SigAlg::SlhDsaSha2_192s => Some(SlhDsaVariant::Sha2_192s),
        SigAlg::SlhDsaSha2_256s => Some(SlhDsaVariant::Sha2_256s),
        SigAlg::Ed25519Legacy | SigAlg::MlDsa65Ed25519 | SigAlg::MlDsa87EcdsaP384 => None,
        #[cfg(feature = "agility-drill")]
        SigAlg::AgilityDrill => None,
    }
}

/// A public key of one suite, accepted by that suite's decoder: the one
/// place its acceptance checks run, so every caller gets the same verdict
/// on the same bytes. Its `Debug` names the suite and prints no key byte,
/// so a key reaches no log through a derived `Debug` of its holder.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    alg: SigAlg,
    bytes: Vec<u8>,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// Decode a public key of `alg`.
    ///
    /// # Errors
    ///
    /// [`KeyError::BadPublicKey`] for a wrong length, or a composite whose
    /// traditional half its rule refuses (an Ed25519 point that does not
    /// re-encode to its bytes or is of small order, a P-384 point off the
    /// curve or not uncompressed). Any bytes of the right length are an
    /// ML-DSA, SLH-DSA or legacy Ed25519 key here, as in the vectors'
    /// reference: the legacy rule refuses an undecodable key when it
    /// verifies.
    pub fn decode(alg: SigAlg, bytes: &[u8]) -> Result<Self, KeyError> {
        let valid = bytes.len() == alg.public_key_len()
            && Combination::of(alg).is_none_or(|c| c.public_key_is_valid(bytes));
        if !valid {
            return Err(KeyError::BadPublicKey);
        }
        Ok(Self {
            alg,
            bytes: bytes.to_vec(),
        })
    }

    /// The suite.
    #[must_use]
    pub const fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key id.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::of(self.alg, &self.bytes)
    }

    /// Verify `signature` over `message` under the suite's rule. Any
    /// malformed signature is `false`.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() > self.alg.max_signature_len() {
            return false;
        }
        match self.alg {
            SigAlg::Ed25519Legacy => ed25519::verify_legacy(&self.bytes, message, signature),
            SigAlg::MlDsa65Ed25519 | SigAlg::MlDsa87EcdsaP384 => {
                Combination::of(self.alg).is_some_and(|c| c.verify(&self.bytes, message, signature))
            }
            SigAlg::SlhDsaSha2_256s | SigAlg::SlhDsaSha2_192s => slh_variant(self.alg)
                .is_some_and(|v| SLH_DSA.verify(v, &self.bytes, message, &[], signature)),
            #[cfg(feature = "agility-drill")]
            SigAlg::AgilityDrill => super::drill::verify(&self.bytes, message, signature),
        }
    }
}

/// A signing key: its suite, its purpose and its key material. Zeroized on
/// drop, never printed.
pub struct SigningKey {
    alg: SigAlg,
    purpose: KeyPurpose,
    material: Zeroizing<Vec<u8>>,
    public: PublicKey,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("alg", &self.alg)
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Derive a key holder's key of `alg` for `purpose` (plan rule R7).
    ///
    /// # Errors
    ///
    /// [`KeyError::NotDerivable`] for [`SigAlg::Ed25519Legacy`].
    pub fn derive(
        seed: &HolderSeed,
        class: KeyClass,
        alg: SigAlg,
        purpose: KeyPurpose,
    ) -> Result<Self, KeyError> {
        if alg == SigAlg::Ed25519Legacy {
            return Err(KeyError::NotDerivable);
        }
        let (salt, info) = derivation_labels(class, alg, purpose);
        let mut material = Zeroizing::new(vec![0u8; alg.key_material_len()]);
        Hkdf::<Sha256>::new(Some(salt.as_bytes()), &seed.0)
            .expand(info.as_bytes(), &mut material)
            .map_err(|_| KeyError::MaterialLength)?;
        Self::from_key_material(alg, purpose, &material)
    }

    /// A key from its key material, the boundary functions of plan rule W5:
    /// for a composite the ML-DSA seed then the traditional part, for
    /// SLH-DSA `SK.seed || SK.prf || PK.seed`, for the legacy suite the
    /// Ed25519 seed.
    ///
    /// # Errors
    ///
    /// [`KeyError::MaterialLength`] for material of another length.
    pub fn from_key_material(
        alg: SigAlg,
        purpose: KeyPurpose,
        material: &[u8],
    ) -> Result<Self, KeyError> {
        if material.len() != alg.key_material_len() {
            return Err(KeyError::MaterialLength);
        }
        let public = match alg {
            SigAlg::Ed25519Legacy => {
                let seed: &[u8; ed25519::SEED_LEN] =
                    material.try_into().map_err(|_| KeyError::MaterialLength)?;
                ed25519::public_key(seed).to_vec()
            }
            SigAlg::MlDsa65Ed25519 | SigAlg::MlDsa87EcdsaP384 => Combination::of(alg)
                .and_then(|c| c.public_key(material))
                .ok_or(KeyError::MaterialLength)?,
            SigAlg::SlhDsaSha2_256s | SigAlg::SlhDsaSha2_192s => slh_variant(alg)
                .and_then(|v| SLH_DSA.public_key(v, material))
                .ok_or(KeyError::MaterialLength)?,
            #[cfg(feature = "agility-drill")]
            SigAlg::AgilityDrill => super::drill::public_key(material),
        };
        Ok(Self {
            alg,
            purpose,
            material: Zeroizing::new(material.to_vec()),
            public: PublicKey::decode(alg, &public)?,
        })
    }

    /// The suite.
    #[must_use]
    pub const fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The purpose.
    #[must_use]
    pub const fn purpose(&self) -> KeyPurpose {
        self.purpose
    }

    /// The public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Sign `message` whole (the signing interface takes no digest, plan
    /// rule R3), hedged with 32 fresh random bytes `rnd`: ML-DSA takes them
    /// whole, SLH-DSA its first `n`; Ed25519 and the RFC 6979 ECDSA half are
    /// deterministic. A repeated `rnd` weakens nothing below the
    /// deterministic variant of each algorithm.
    ///
    /// # Errors
    ///
    /// [`KeyError::SignFailed`] if the backend returns no signature.
    pub fn sign(&self, message: &[u8], rnd: &Hedge) -> Result<Vec<u8>, KeyError> {
        match self.alg {
            SigAlg::Ed25519Legacy => {
                let seed: &[u8; ed25519::SEED_LEN] = self
                    .material
                    .as_slice()
                    .try_into()
                    .map_err(|_| KeyError::SignFailed)?;
                Ok(ed25519::sign(seed, message).to_vec())
            }
            SigAlg::MlDsa65Ed25519 | SigAlg::MlDsa87EcdsaP384 => Combination::of(self.alg)
                .and_then(|c| c.sign(&self.material, message, rnd))
                .ok_or(KeyError::SignFailed),
            SigAlg::SlhDsaSha2_256s | SigAlg::SlhDsaSha2_192s => slh_variant(self.alg)
                .and_then(|v| SLH_DSA.sign(v, &self.material, message, &[], &rnd[..v.n()]))
                .ok_or(KeyError::SignFailed),
            #[cfg(feature = "agility-drill")]
            SigAlg::AgilityDrill => Ok(super::drill::sign(self.public.as_bytes(), message)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_class_label_is_lowercase_ascii_with_underscores() {
        assert!(KeyClass::new("release_signer").is_ok());
        assert_eq!(KeyClass::new(""), Err(KeyError::BadClass));
        assert_eq!(KeyClass::new("Root"), Err(KeyError::BadClass));
        assert_eq!(KeyClass::new("root/v2"), Err(KeyError::BadClass));
    }

    #[test]
    fn the_identity_labels_are_those_of_the_account_key_table() {
        assert_eq!(
            derivation_labels(KeyClass::IDENTITY, SigAlg::WALLET, KeyPurpose::Objects),
            (
                "warren/identity/v1".to_owned(),
                "warren/identity/mldsa65_ed25519_sha512/v1".to_owned()
            )
        );
        assert_eq!(
            derivation_labels(
                KeyClass::IDENTITY,
                SigAlg::ACCOUNT_HASH_ANCHOR,
                KeyPurpose::SuccessionOnly
            )
            .1,
            "warren/identity/anchor/slh_dsa_sha2_192s/v1"
        );
    }

    #[test]
    fn a_wclaude_member_seal_key_has_its_own_class_and_suite_labels() {
        assert_eq!(
            kem_derivation_labels(KeyClass::WCLAUDE_MEMBER, KemSuite::XWing768),
            (
                "warren/wclaude_member/v1".to_owned(),
                "warren/wclaude_member/xwing_sha256_chacha20poly1305/v1".to_owned()
            )
        );
    }

    #[test]
    fn a_seal_key_is_the_hkdf_of_the_holder_seed_under_its_labels() {
        let seed = [9u8; 32];
        let mut expected = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"warren/wclaude_member/v1"), &seed)
            .expand(
                b"warren/wclaude_member/xwing_sha256_chacha20poly1305/v1",
                &mut expected,
            )
            .expect("32 bytes");
        let material = derive_kem_key_material(
            &HolderSeed::from_bytes(seed),
            KeyClass::WCLAUDE_MEMBER,
            KemSuite::XWing768,
        )
        .expect("material");
        assert_eq!(material.as_slice(), &expected[..]);
        assert_eq!(material.len(), KemSuite::XWing768.key_material_len());
    }

    #[test]
    fn a_seal_key_of_one_class_is_unrelated_to_the_same_seed_in_another() {
        let seed = HolderSeed::from_bytes([9u8; 32]);
        let member = derive_kem_key_material(&seed, KeyClass::WCLAUDE_MEMBER, KemSuite::XWing768)
            .expect("material");
        let identity = derive_kem_key_material(&seed, KeyClass::IDENTITY, KemSuite::XWing768)
            .expect("material");
        assert_ne!(member.as_slice(), identity.as_slice());
    }

    #[test]
    fn the_legacy_key_is_never_derived_by_the_labelled_rule() {
        let seed = HolderSeed::from_bytes([1; 32]);
        assert_eq!(
            SigningKey::derive(
                &seed,
                KeyClass::IDENTITY,
                SigAlg::Ed25519Legacy,
                KeyPurpose::Objects
            )
            .err(),
            Some(KeyError::NotDerivable)
        );
    }

    #[test]
    fn the_composite_ed25519_half_differs_from_the_legacy_key_of_the_same_seed() {
        // The address key of a wallet is HKDF(seed, "warren/identity/v1",
        // "vpn-node-key") fed to Ed25519; the composite derives its Ed25519
        // half under its own label, so it is a new key (RFC 10073 section 3.1).
        let wallet = [5u8; 32];
        let mut legacy_seed = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"warren/identity/v1"), &wallet)
            .expand(b"vpn-node-key", &mut legacy_seed)
            .expect("32 bytes");
        let legacy = ed25519::public_key(&legacy_seed);
        let composite = SigningKey::derive(
            &HolderSeed::from_bytes(wallet),
            KeyClass::IDENTITY,
            SigAlg::WALLET,
            KeyPurpose::Objects,
        )
        .expect("a key");
        let half = &composite.public_key().as_bytes()[1952..];
        assert_eq!(half.len(), 32);
        assert_ne!(half, &legacy[..]);
    }

    #[test]
    fn a_seed_file_reads_as_64_hex_digits_and_nothing_else() {
        let class = KeyClass::new("release_signer").expect("class");
        let derive = |seed: &HolderSeed| {
            SigningKey::derive(seed, class, SigAlg::ANCHOR, KeyPurpose::Objects)
                .expect("a key")
                .public_key()
                .key_id()
        };
        let from_file = HolderSeed::from_hex(&format!("{}\n", "a5".repeat(32))).expect("seed");
        assert_eq!(
            derive(&from_file),
            derive(&HolderSeed::from_bytes([0xa5; 32]))
        );
        for refused in [
            "",
            "a5",
            &"a5".repeat(33),
            &"zz".repeat(32),
            &"a5 ".repeat(32),
        ] {
            assert_eq!(
                HolderSeed::from_hex(refused).err(),
                Some(KeyError::BadSeed),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_hedge_is_the_randomness_every_signer_takes() {
        let key = SigningKey::from_key_material(SigAlg::ANCHOR, KeyPurpose::Objects, &[3; 88])
            .expect("a key");
        let hedge = Hedge::default();
        assert!(key.sign(b"body", &hedge).is_ok());
    }

    #[test]
    fn material_of_the_wrong_length_is_refused() {
        assert_eq!(
            SigningKey::from_key_material(SigAlg::ANCHOR, KeyPurpose::Objects, &[0; 64]).err(),
            Some(KeyError::MaterialLength)
        );
    }

    #[test]
    fn no_key_type_prints_a_key_byte() {
        let key = SigningKey::from_key_material(SigAlg::WALLET, KeyPurpose::Objects, &[0xab; 64])
            .expect("a key");
        let printed = format!(
            "{key:?} {:?} {:?} {:?}",
            HolderSeed::from_bytes([0xab; 32]),
            key.public_key(),
            key.public_key().key_id()
        );
        // A derived Debug prints bytes as a bracketed list of numbers.
        assert!(
            !printed.contains('[') && !printed.contains("171"),
            "{printed}"
        );
    }
}
