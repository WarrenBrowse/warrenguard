//! The exit string: the one line a self-hosted exit hands its owner to paste
//! into a client.
//!
//! It carries what a signed exit descriptor covers: the exit id, the identity
//! key set (each key under its [`SigAlg`] number) and the seal key set (each
//! key under its [`KemSuite`] number, in the encoding the suite gives its
//! public key). It carries no signature: a new format signed by one key of
//! the frozen suite is what the signature policy forbids, and the owner's
//! trust is the paste itself. It carries no endpoint either: the server knows
//! the address it binds, only its owner knows the address it is reached at.
//!
//! The checksum tells a truncated or altered paste from a good one and claims
//! nothing more. [`ExitString::write`] and [`ExitString::read`] are the one
//! writer and the one reader, so the server and the client cannot drift, and
//! both run every key through the decoder of its registry number.
//!
//! Layout, every integer big-endian:
//!
//! ```text
//! wgexit1: hex( body || checksum )
//! body     = exit id (16 bytes)
//!            || identity key count (u8) || { SigAlg u16 || length u16 || key }
//!            || seal key count (u8)     || { KemSuite u16 || length u16 || key }
//! checksum = the first 4 bytes of the suite digest of ( "wgexit1:" || body )
//! ```

use warrenguard_suite::frozen::{FROZEN_PUBLIC_KEY_LEN, frozen_verifying_key};
use warrenguard_suite::seal::{PublicKeyError, check_public_key, classical, kdf};
use warrenguard_suite::{KemSuite, SigAlg};
use warrenguard_wire::EXIT_ID_LEN;

use crate::session::ExitId;

/// The version prefix every exit string of this layout starts with.
pub const EXIT_STRING_PREFIX: &str = "wgexit1:";

/// Length of the checksum at the end of the decoded string.
const CHECKSUM_LEN: usize = 4;

/// Why an exit string is refused. Names the check and, where it helps the
/// owner, a registry number or a length; never a key byte or the exit id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ExitStringError {
    /// The text does not start with [`EXIT_STRING_PREFIX`].
    #[error("not an exit string of a version this reader knows")]
    Prefix,
    /// The text after the prefix is not hexadecimal.
    #[error("the exit string is not hexadecimal")]
    Encoding,
    /// The checksum does not match: the paste is truncated or altered.
    #[error("the exit string is truncated or altered (its checksum does not match)")]
    Checksum,
    /// A field runs past the end of the string.
    #[error("the exit string ends inside a field")]
    Truncated,
    /// Bytes follow the last field.
    #[error("the exit string carries bytes after its last field")]
    TrailingBytes,
    /// An identity key under a signature suite number the registry does not
    /// hold.
    #[error("identity key under signature suite {0:#06x}, which is not in the registry")]
    UnknownSigAlg(u16),
    /// A seal key under a KEM suite number this build does not implement
    /// (unknown or reserved).
    #[error("seal key under KEM suite {0:#06x}, which this build does not implement")]
    UnknownKemSuite(u16),
    /// An identity key of another length than its suite's.
    #[error("identity key of {got} bytes, its suite takes {expected}")]
    IdentityKeyLength {
        /// Observed length.
        got: usize,
        /// The suite's public key length.
        expected: usize,
    },
    /// An identity key its suite's decoder refuses, or a frozen-suite key of
    /// small order, under which strict verification refuses every signature.
    #[error("identity key fails its suite's decoder")]
    IdentityKeyRejected,
    /// An identity key of a registry suite this build cannot decode (built
    /// without the signature suites).
    #[error("identity key of a signature suite this build cannot read")]
    IdentityKeyUnreadable,
    /// A seal key of another length than its suite's.
    #[error("seal key of {got} bytes, its suite takes {expected}")]
    SealKeyLength {
        /// Observed length.
        got: usize,
        /// The suite's public key length.
        expected: usize,
    },
    /// A seal key its suite's decoder refuses (for the ML-KEM half of X-Wing,
    /// the FIPS 203 section 7.2 modulus check).
    #[error("seal key fails its suite's decoder")]
    SealKeyRejected,
    /// No identity key: a client could not authenticate the exit.
    #[error("the exit string carries no identity key")]
    NoIdentityKey,
    /// No seal key: a client could not seal to the exit.
    #[error("the exit string carries no seal key")]
    NoSealKey,
    /// Two identity keys under one suite number.
    #[error("two identity keys under signature suite {0:#06x}")]
    DuplicateIdentityKey(u16),
    /// Two seal keys under one suite number.
    #[error("two seal keys under KEM suite {0:#06x}")]
    DuplicateSealKey(u16),
    /// The classical half of the hybrid seal key is not the classical seal
    /// key. An exit holds one classical seal key and a descriptor carries
    /// one, so no exit prints two; a hybrid seal to such a string fails at
    /// the exit.
    #[error("the hybrid and the classical seal keys carry two different classical keys")]
    SealKeysDisagree,
    /// More keys of one kind than the count field holds (writer only).
    #[error("more keys of one kind than an exit string holds")]
    TooManyKeys,
}

impl ExitStringError {
    /// A stable code for the reason, for a client's message table, its logs
    /// and the shared vectors.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Prefix => "prefix",
            Self::Encoding => "encoding",
            Self::Checksum => "checksum",
            Self::Truncated => "truncated",
            Self::TrailingBytes => "trailing_bytes",
            Self::UnknownSigAlg(_) => "unknown_sig_alg",
            Self::UnknownKemSuite(_) => "unknown_kem_suite",
            Self::IdentityKeyLength { .. } => "identity_key_length",
            Self::IdentityKeyRejected => "identity_key_rejected",
            Self::IdentityKeyUnreadable => "identity_key_unreadable",
            Self::SealKeyLength { .. } => "seal_key_length",
            Self::SealKeyRejected => "seal_key_rejected",
            Self::NoIdentityKey => "no_identity_key",
            Self::NoSealKey => "no_seal_key",
            Self::DuplicateIdentityKey(_) => "duplicate_identity_key",
            Self::DuplicateSealKey(_) => "duplicate_seal_key",
            Self::SealKeysDisagree => "seal_keys_disagree",
            Self::TooManyKeys => "too_many_keys",
        }
    }
}

/// A checked exit string: every key has passed the decoder of its registry
/// number. Built by [`ExitString::new`] on the server and by
/// [`ExitString::read`] on the client.
#[derive(Clone, PartialEq, Eq)]
pub struct ExitString {
    exit_id: ExitId,
    identity_keys: Vec<(SigAlg, Vec<u8>)>,
    seal_keys: Vec<(KemSuite, Vec<u8>)>,
}

impl core::fmt::Debug for ExitString {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let identity: Vec<SigAlg> = self.identity_keys.iter().map(|(alg, _)| *alg).collect();
        let seal: Vec<KemSuite> = self.seal_keys.iter().map(|(suite, _)| *suite).collect();
        f.debug_struct("ExitString")
            .field("identity_suites", &identity)
            .field("seal_suites", &seal)
            .finish_non_exhaustive()
    }
}

impl ExitString {
    /// An exit string of these keys, each checked by the decoder of its
    /// registry number. The order is kept: a server lists its seal suites
    /// strongest first.
    ///
    /// # Errors
    ///
    /// The [`ExitStringError`] a reader would give the same keys.
    pub fn new(
        exit_id: ExitId,
        identity_keys: Vec<(SigAlg, Vec<u8>)>,
        seal_keys: Vec<(KemSuite, Vec<u8>)>,
    ) -> Result<Self, ExitStringError> {
        if identity_keys.len() > usize::from(u8::MAX) || seal_keys.len() > usize::from(u8::MAX) {
            return Err(ExitStringError::TooManyKeys);
        }
        if identity_keys.is_empty() {
            return Err(ExitStringError::NoIdentityKey);
        }
        if seal_keys.is_empty() {
            return Err(ExitStringError::NoSealKey);
        }
        for (i, (alg, key)) in identity_keys.iter().enumerate() {
            if identity_keys[..i].iter().any(|(seen, _)| seen == alg) {
                return Err(ExitStringError::DuplicateIdentityKey(alg.id()));
            }
            check_identity_key(*alg, key)?;
        }
        for (i, (suite, key)) in seal_keys.iter().enumerate() {
            if seal_keys[..i].iter().any(|(seen, _)| seen == suite) {
                return Err(ExitStringError::DuplicateSealKey(suite.id()));
            }
            check_seal_key(*suite, key)?;
        }
        let exit = Self {
            exit_id,
            identity_keys,
            seal_keys,
        };
        if let (Some(hybrid), Some(classical)) = (
            exit.seal_key(KemSuite::FROZEN_HYBRID),
            exit.seal_key(KemSuite::FROZEN_CLASSICAL),
        ) && hybrid_classical_half(hybrid) != classical
        {
            return Err(ExitStringError::SealKeysDisagree);
        }
        Ok(exit)
    }

    /// Read a pasted exit string. Whitespace anywhere (the Unicode
    /// White_Space characters) is ignored, since a paste may wrap.
    ///
    /// # Errors
    ///
    /// The [`ExitStringError`] naming the first check that refuses it.
    pub fn read(text: &str) -> Result<Self, ExitStringError> {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let payload = compact
            .strip_prefix(EXIT_STRING_PREFIX)
            .ok_or(ExitStringError::Prefix)?;
        let decoded = hex::decode(payload).map_err(|_| ExitStringError::Encoding)?;
        if decoded.len() < CHECKSUM_LEN {
            return Err(ExitStringError::Checksum);
        }
        let (body, checksum) = decoded.split_at(decoded.len() - CHECKSUM_LEN);
        if checksum != checksum_of(body) {
            return Err(ExitStringError::Checksum);
        }

        let mut cursor = Cursor { rest: body };
        let exit_id: [u8; EXIT_ID_LEN] = cursor
            .take(EXIT_ID_LEN)?
            .try_into()
            .map_err(|_| ExitStringError::Truncated)?;
        let mut identity_keys = Vec::new();
        for _ in 0..cursor.u8()? {
            let id = cursor.u16()?;
            let key = cursor.key()?;
            let alg = SigAlg::try_from(id).map_err(|_| ExitStringError::UnknownSigAlg(id))?;
            identity_keys.push((alg, key.to_vec()));
        }
        let mut seal_keys = Vec::new();
        for _ in 0..cursor.u8()? {
            let id = cursor.u16()?;
            let key = cursor.key()?;
            let suite = KemSuite::try_from(id).map_err(|_| ExitStringError::UnknownKemSuite(id))?;
            seal_keys.push((suite, key.to_vec()));
        }
        if !cursor.rest.is_empty() {
            return Err(ExitStringError::TrailingBytes);
        }
        Self::new(ExitId::from_bytes(exit_id), identity_keys, seal_keys)
    }

    /// The exit string, prefix included, as one line with no whitespace.
    #[must_use]
    pub fn write(&self) -> String {
        let mut body = Vec::new();
        body.extend_from_slice(self.exit_id.as_bytes());
        write_keys(
            &mut body,
            self.identity_keys.iter().map(|(alg, key)| (alg.id(), key)),
        );
        write_keys(
            &mut body,
            self.seal_keys.iter().map(|(suite, key)| (suite.id(), key)),
        );
        let checksum = checksum_of(&body);
        body.extend_from_slice(&checksum);
        format!("{EXIT_STRING_PREFIX}{}", hex::encode(body))
    }

    /// The exit id.
    #[must_use]
    pub fn exit_id(&self) -> ExitId {
        self.exit_id
    }

    /// The identity keys, in the order the string lists them.
    pub fn identity_keys(&self) -> impl Iterator<Item = (SigAlg, &[u8])> {
        self.identity_keys
            .iter()
            .map(|(alg, key)| (*alg, key.as_slice()))
    }

    /// The identity key under `alg`, if the string carries one.
    #[must_use]
    pub fn identity_key(&self, alg: SigAlg) -> Option<&[u8]> {
        self.identity_keys()
            .find(|(listed, _)| *listed == alg)
            .map(|(_, key)| key)
    }

    /// The seal keys, in the order the string lists them (strongest first
    /// from a server).
    pub fn seal_keys(&self) -> impl Iterator<Item = (KemSuite, &[u8])> {
        self.seal_keys
            .iter()
            .map(|(suite, key)| (*suite, key.as_slice()))
    }

    /// The seal key of `suite`, in the encoding the suite gives its public
    /// key, if the string carries one.
    #[must_use]
    pub fn seal_key(&self, suite: KemSuite) -> Option<&[u8]> {
        self.seal_keys()
            .find(|(listed, _)| *listed == suite)
            .map(|(_, key)| key)
    }

    /// The classical seal key, the one classical key field of a descriptor:
    /// the classical suite's key, or else the classical half of the hybrid
    /// key (an exit whose seal floor drops the classical suite lists only the
    /// hybrid). `new` has checked that the two agree when both are listed.
    #[must_use]
    pub fn classical_seal_key(&self) -> Option<[u8; classical::KEY_LEN]> {
        let key = self.seal_key(KemSuite::FROZEN_CLASSICAL).or_else(|| {
            self.seal_key(KemSuite::FROZEN_HYBRID)
                .map(hybrid_classical_half)
        })?;
        key.try_into().ok()
    }

    /// The post-quantum half of the hybrid seal key, the encapsulation key
    /// field of a descriptor, if the string lists the hybrid suite.
    #[must_use]
    pub fn hybrid_encapsulation_key(&self) -> Option<&[u8]> {
        self.seal_key(KemSuite::FROZEN_HYBRID)
            .map(|key| &key[..key.len() - classical::KEY_LEN])
    }
}

/// The classical half of a hybrid seal key, which the suite encodes as its
/// post-quantum key followed by the classical key. `new` has checked the
/// length, so the slice is in bounds.
fn hybrid_classical_half(key: &[u8]) -> &[u8] {
    &key[key.len().saturating_sub(classical::KEY_LEN)..]
}

fn check_identity_key(alg: SigAlg, key: &[u8]) -> Result<(), ExitStringError> {
    let expected = alg.public_key_len();
    if key.len() != expected {
        return Err(ExitStringError::IdentityKeyLength {
            got: key.len(),
            expected,
        });
    }
    if alg == SigAlg::FROZEN_FORMATS {
        let key: &[u8; FROZEN_PUBLIC_KEY_LEN] = key
            .try_into()
            .map_err(|_| ExitStringError::IdentityKeyRejected)?;
        // A small-order key decodes, but the strict verification every
        // frozen signature goes through refuses every signature under it: a
        // string carrying one names an exit no client could ever authenticate.
        return frozen_verifying_key(key)
            .filter(|key| !key.is_weak())
            .map(|_| ())
            .ok_or(ExitStringError::IdentityKeyRejected);
    }
    check_registry_identity_key(alg, key)
}

#[cfg(feature = "signatures")]
fn check_registry_identity_key(alg: SigAlg, key: &[u8]) -> Result<(), ExitStringError> {
    warrenguard_suite::signature::PublicKey::decode(alg, key)
        .map(|_| ())
        .map_err(|_| ExitStringError::IdentityKeyRejected)
}

#[cfg(not(feature = "signatures"))]
fn check_registry_identity_key(_alg: SigAlg, _key: &[u8]) -> Result<(), ExitStringError> {
    Err(ExitStringError::IdentityKeyUnreadable)
}

fn check_seal_key(suite: KemSuite, key: &[u8]) -> Result<(), ExitStringError> {
    check_public_key(suite, key).map_err(|e| match e {
        PublicKeyError::Length { got, expected } => {
            ExitStringError::SealKeyLength { got, expected }
        }
        _ => ExitStringError::SealKeyRejected,
    })
}

fn checksum_of(body: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = kdf::digest(&[EXIT_STRING_PREFIX.as_bytes(), body]);
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

fn write_keys<'a>(out: &mut Vec<u8>, keys: impl ExactSizeIterator<Item = (u16, &'a Vec<u8>)>) {
    // `new` holds the count to a `u8` and every registry key length to a
    // `u16`, so neither cast truncates.
    out.push(u8::try_from(keys.len()).unwrap_or(u8::MAX));
    for (id, key) in keys {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&u16::try_from(key.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(key);
    }
}

struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ExitStringError> {
        if self.rest.len() < n {
            return Err(ExitStringError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, ExitStringError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ExitStringError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn key(&mut self) -> Result<&'a [u8], ExitStringError> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }
}

#[cfg(test)]
mod tests {
    use warrenguard_suite::frozen::{FrozenSigner, frozen_signing_key};
    use warrenguard_suite::seal::hybrid::XWingRecipientSecretKey;

    use super::*;

    const EXIT: ExitId = ExitId::from_bytes([0x3c; EXIT_ID_LEN]);

    /// The keys a server built from fixed seeds publishes: its identity key
    /// under the frozen suite, its hybrid seal key, then its classical one.
    type Keys<Number> = Vec<(Number, Vec<u8>)>;

    fn server_keys() -> (Keys<SigAlg>, Keys<KemSuite>) {
        let identity = frozen_signing_key(&[0x11; FROZEN_PUBLIC_KEY_LEN]).frozen_public_key();
        let (_, seal) = XWingRecipientSecretKey::derive_deterministic(&[1; 32], &[2; 32], &[3; 32]);
        (
            vec![(SigAlg::FROZEN_FORMATS, identity.to_vec())],
            vec![
                (KemSuite::FROZEN_HYBRID, seal.to_xwing_public_bytes()),
                (KemSuite::FROZEN_CLASSICAL, seal.x25519_pubkey().to_vec()),
            ],
        )
    }

    /// An exit string written field by field, apart from the engine writer,
    /// with a valid checksum: the reader must judge its content, not its
    /// integrity.
    fn hand_written(identity: &[(u16, &[u8])], seal: &[(u16, &[u8])]) -> String {
        let mut body = EXIT.as_bytes().to_vec();
        for keys in [identity, seal] {
            body.push(u8::try_from(keys.len()).expect("a few keys"));
            for (id, key) in keys {
                body.extend_from_slice(&id.to_be_bytes());
                body.extend_from_slice(&u16::try_from(key.len()).expect("short").to_be_bytes());
                body.extend_from_slice(key);
            }
        }
        checksummed(body)
    }

    /// Any body, under its valid checksum.
    fn checksummed(mut body: Vec<u8>) -> String {
        let digest = kdf::digest(&[EXIT_STRING_PREFIX.as_bytes(), &body]);
        body.extend_from_slice(&digest[..CHECKSUM_LEN]);
        format!("{EXIT_STRING_PREFIX}{}", hex::encode(body))
    }

    #[test]
    fn an_exit_string_round_trips_through_the_engine_reader() {
        let (identity, seal) = server_keys();
        let written = ExitString::new(EXIT, identity.clone(), seal.clone())
            .expect("a server's own keys pass their decoders")
            .write();

        let read = ExitString::read(&written).expect("the engine reads what it writes");

        assert_eq!(read.exit_id(), EXIT);
        assert_eq!(
            read.seal_keys()
                .map(|(suite, key)| (suite, key.to_vec()))
                .collect::<Vec<_>>(),
            seal,
            "every seal key, in the server's order"
        );
        assert_eq!(
            read.identity_key(SigAlg::FROZEN_FORMATS),
            Some(identity[0].1.as_slice())
        );
        let (lattice, classical_half) = seal[0].1.split_at(seal[0].1.len() - classical::KEY_LEN);
        assert_eq!(
            read.classical_seal_key().as_ref().map(|k| &k[..]),
            Some(&seal[1].1[..])
        );
        assert_eq!(
            read.classical_seal_key().as_ref().map(|k| &k[..]),
            Some(classical_half)
        );
        assert_eq!(read.hybrid_encapsulation_key(), Some(lattice));
        assert_eq!(read.write(), written, "one string per key set");
        let wrapped: String = written
            .as_bytes()
            .chunks(64)
            .map(|line| format!("  {}\n", core::str::from_utf8(line).expect("ascii")))
            .collect();
        assert_eq!(
            ExitString::read(&wrapped),
            Ok(read),
            "a paste that wrapped reads the same"
        );
    }

    #[test]
    fn a_truncated_or_altered_exit_string_is_refused_without_a_panic() {
        let (identity, seal) = server_keys();
        let written = ExitString::new(EXIT, identity, seal)
            .expect("valid keys")
            .write();

        for end in 0..written.len() {
            assert!(
                ExitString::read(&written[..end]).is_err(),
                "a paste cut at {end} must not read"
            );
        }
        for at in EXIT_STRING_PREFIX.len()..written.len() {
            let mut altered = written.clone().into_bytes();
            altered[at] = if altered[at] == b'0' { b'1' } else { b'0' };
            let altered = String::from_utf8(altered).expect("ascii");
            assert_eq!(
                ExitString::read(&altered).map(|_| ()),
                Err(ExitStringError::Checksum),
                "a digit changed at {at} must fail the checksum"
            );
        }
        assert_eq!(
            ExitString::read(&written.replacen("wgexit1", "wgexit2", 1)).map(|_| ()),
            Err(ExitStringError::Prefix)
        );
        assert_eq!(
            ExitString::read(&format!("{EXIT_STRING_PREFIX}zz")).map(|_| ()),
            Err(ExitStringError::Encoding)
        );
    }

    #[test]
    fn an_exit_string_with_an_unknown_registry_number_is_refused_with_a_named_reason() {
        let (identity, seal) = server_keys();
        let reserved = KemSuite::RESERVED_IDS[0];

        let id = identity[0].1.as_slice();
        let unknown_seal = hand_written(&[(1, id)], &[(reserved, seal[0].1.as_slice())]);
        let unknown_identity = hand_written(&[(0x0fff, id)], &[(1, seal[1].1.as_slice())]);

        let err = ExitString::read(&unknown_seal).expect_err("a reserved suite is refused");
        assert_eq!(err, ExitStringError::UnknownKemSuite(reserved));
        assert_eq!(err.reason(), "unknown_kem_suite");
        assert!(err.to_string().contains("0x0003"), "the number is named");
        let err = ExitString::read(&unknown_identity).expect_err("an unknown suite is refused");
        assert_eq!(err, ExitStringError::UnknownSigAlg(0x0fff));
        assert_eq!(err.reason(), "unknown_sig_alg");
    }

    #[test]
    fn an_exit_string_whose_post_quantum_key_fails_its_decoder_is_refused() {
        let (identity, seal) = server_keys();
        let mut bad = seal[0].1.clone();
        // The first 12-bit coefficient of the ML-KEM key set to 4095, above
        // q = 3329: the FIPS 203 section 7.2 check refuses it.
        bad[0] = 0xff;
        bad[1] |= 0x0f;

        let pasted = hand_written(
            &[(1, identity[0].1.as_slice())],
            &[(KemSuite::FROZEN_HYBRID.id(), bad.as_slice())],
        );

        assert_eq!(
            ExitString::read(&pasted).map(|_| ()),
            Err(ExitStringError::SealKeyRejected)
        );
        assert_eq!(
            ExitString::new(EXIT, identity, vec![(KemSuite::FROZEN_HYBRID, bad)]).map(|_| ()),
            Err(ExitStringError::SealKeyRejected),
            "the writer refuses what the reader refuses"
        );
    }

    #[test]
    fn a_string_without_keys_with_a_repeat_or_with_a_wrong_length_is_refused() {
        let (identity, seal) = server_keys();
        let id = identity[0].1.as_slice();
        let classical = seal[1].1.as_slice();
        let cases = [
            (hand_written(&[], &[(1, classical)]), "no_identity_key"),
            (hand_written(&[(1, id)], &[]), "no_seal_key"),
            (
                hand_written(&[(1, id)], &[(1, classical), (1, classical)]),
                "duplicate_seal_key",
            ),
            (
                hand_written(&[(1, id), (1, id)], &[(1, classical)]),
                "duplicate_identity_key",
            ),
            (
                hand_written(&[(1, &id[1..])], &[(1, classical)]),
                "identity_key_length",
            ),
            (
                hand_written(&[(1, id)], &[(1, &classical[1..])]),
                "seal_key_length",
            ),
        ];
        for (pasted, reason) in cases {
            assert_eq!(
                ExitString::read(&pasted)
                    .map(|_| ())
                    .map_err(|e| e.reason()),
                Err(reason)
            );
        }
    }

    #[test]
    fn a_field_running_past_the_end_is_refused_as_truncated() {
        let (identity, seal) = server_keys();
        let id = identity[0].1.as_slice();
        let classical = seal[1].1.as_slice();
        let field = |id: u16, key: &[u8]| {
            let mut out = id.to_be_bytes().to_vec();
            out.extend_from_slice(&u16::try_from(key.len()).expect("short").to_be_bytes());
            out.extend_from_slice(key);
            out
        };
        let mut two_announced_one_given = EXIT.as_bytes().to_vec();
        two_announced_one_given.push(1);
        two_announced_one_given.extend(field(1, id));
        two_announced_one_given.push(2);
        two_announced_one_given.extend(field(1, classical));
        let mut key_longer_than_the_rest = EXIT.as_bytes().to_vec();
        key_longer_than_the_rest.push(1);
        key_longer_than_the_rest.extend(field(1, id));
        key_longer_than_the_rest.push(1);
        key_longer_than_the_rest.extend(field(1, classical));
        // The classical key's length field, raised by one over the 32 bytes
        // that follow it.
        let at = key_longer_than_the_rest.len() - classical.len() - 1;
        key_longer_than_the_rest[at] += 1;
        let exit_id_cut = EXIT.as_bytes()[..8].to_vec();

        for body in [
            two_announced_one_given,
            key_longer_than_the_rest,
            exit_id_cut,
        ] {
            assert_eq!(
                ExitString::read(&checksummed(body)).map(|_| ()),
                Err(ExitStringError::Truncated)
            );
        }
    }

    #[test]
    fn more_keys_of_one_kind_than_the_count_holds_are_refused_by_the_writer() {
        let (identity, seal) = server_keys();
        let identity = vec![identity[0].clone(); usize::from(u8::MAX) + 1];
        assert_eq!(
            ExitString::new(EXIT, identity, seal).map(|_| ()),
            Err(ExitStringError::TooManyKeys)
        );
    }

    #[test]
    fn a_small_order_identity_key_is_refused() {
        let (_, seal) = server_keys();
        let classical = seal[1].1.as_slice();
        // y = 0 (a point of order 4), y = 1 (the neutral point), and y = p,
        // which the decoder reduces to y = 0.
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        let mut neutral = [0; 32];
        neutral[0] = 1;
        for key in [[0; 32], neutral, p] {
            assert_eq!(
                ExitString::read(&hand_written(&[(1, &key)], &[(1, classical)])).map(|_| ()),
                Err(ExitStringError::IdentityKeyRejected)
            );
        }
    }

    #[test]
    fn a_classical_seal_key_the_hybrid_key_does_not_carry_is_refused() {
        let (identity, seal) = server_keys();
        let mut other = seal[1].1.clone();
        other[0] ^= 1;
        assert!(check_seal_key(KemSuite::FROZEN_CLASSICAL, &other).is_ok());

        let disagreeing = vec![
            (KemSuite::FROZEN_HYBRID, seal[0].1.clone()),
            (KemSuite::FROZEN_CLASSICAL, other),
        ];
        assert_eq!(
            ExitString::new(EXIT, identity.clone(), disagreeing).map(|_| ()),
            Err(ExitStringError::SealKeysDisagree)
        );

        let hybrid_only = ExitString::new(EXIT, identity.clone(), vec![seal[0].clone()])
            .expect("an exit whose floor drops the classical suite");
        assert_eq!(
            hybrid_only.classical_seal_key().as_ref().map(|k| &k[..]),
            Some(&seal[1].1[..]),
            "the classical key comes from the hybrid key"
        );
        let classical_only = ExitString::new(EXIT, identity, vec![seal[1].clone()])
            .expect("an exit with a separate multi-hop key");
        assert_eq!(classical_only.hybrid_encapsulation_key(), None);
    }

    /// CI builds this crate with the seal and without the signature suites:
    /// a key of a registry suite it cannot decode is named as such, never
    /// taken on its length.
    #[cfg(not(feature = "signatures"))]
    #[test]
    fn an_identity_key_this_build_cannot_decode_is_refused_as_unreadable() {
        let (_, seal) = server_keys();
        let key = vec![0x42; SigAlg::WALLET.public_key_len()];
        assert_eq!(
            ExitString::read(&hand_written(
                &[(SigAlg::WALLET.id(), &key)],
                &[(1, seal[1].1.as_slice())]
            ))
            .map_err(|e| e.reason())
            .map(|_| ()),
            Err("identity_key_unreadable")
        );
    }

    #[test]
    fn debug_output_names_the_suites_and_no_key() {
        let (identity, seal) = server_keys();
        let exit = ExitString::new(EXIT, identity, seal).expect("valid keys");
        assert_eq!(
            format!("{exit:?}"),
            "ExitString { identity_suites: [Ed25519Legacy], seal_suites: [XWing768, Dhkem], .. }"
        );
    }
}
