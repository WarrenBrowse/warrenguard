//! Succession statements (plan rule R13): how a trust anchor moves to its
//! next key set without trusting the channel that carries the news.
//!
//! A statement names the subject, a generation number and the new key set,
//! and is signed under the policy in force by the keys of the generation it
//! replaces. A verifier holds the anchor at some generation and replays the
//! statements it missed, in order; the first refusal stops the replay and the
//! verifier keeps the last generation it reached.
//!
//! The statement body is `"warren/succession/v1"` followed by postcard
//! `{subject: bytes, generation: u64, keys: [{alg: u16, purpose: u8,
//! public_key: bytes}]}`; the signed form is postcard `{statement: bytes,
//! signatures: set}`, the set of [`super::set`] over the statement bytes.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::keys::{KeyError, KeyPurpose, PublicKey, SigningKey};
use super::set::{AnchorKey, SetRefusal, SignatureSet, Verification, evaluate};
use crate::{PolicyRow, SigAlg, SigPolicy};

const SUCCESSION_DOMAIN: &[u8] = b"warren/succession/v1";

/// Why a succession statement is refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SuccessionError {
    /// The row is the frozen legacy policy, under which no anchor moves.
    #[error("legacy_policy")]
    LegacyPolicy,
    /// Bytes that are not a signed statement, or a statement naming a key of
    /// a registered suite its decoder refuses.
    #[error("malformed")]
    Malformed,
    /// A statement about another subject.
    #[error("subject_mismatch")]
    SubjectMismatch,
    /// A generation at or below the anchor's: a replay.
    #[error("stale_generation")]
    StaleGeneration,
    /// A generation past the next one: a statement is missing.
    #[error("generation_gap")]
    GenerationGap,
    /// A key set with no key of a registered suite.
    #[error("empty_key_set")]
    EmptyKeySet,
    /// The signatures leave a clause of the policy uncovered.
    #[error("{0}")]
    Uncovered(SetRefusal),
}

#[derive(Serialize, Deserialize)]
struct WireKey {
    alg: u16,
    purpose: u8,
    public_key: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WireStatement {
    subject: Vec<u8>,
    generation: u64,
    keys: Vec<WireKey>,
}

/// A decoded statement. Keys of suites this build does not know are dropped:
/// it could neither verify with them nor hand them on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessionStatement {
    /// The anchor the statement is about.
    pub subject: Vec<u8>,
    /// The generation it establishes.
    pub generation: u64,
    /// The new key set, registered suites only.
    pub keys: Vec<AnchorKey>,
}

impl SuccessionStatement {
    /// The statement body the signatures cover.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let wire = WireStatement {
            subject: self.subject.clone(),
            generation: self.generation,
            keys: self
                .keys
                .iter()
                .map(|key| WireKey {
                    alg: key.key.alg().id(),
                    purpose: key.purpose.wire(),
                    public_key: key.key.as_bytes().to_vec(),
                })
                .collect(),
        };
        let mut out = SUCCESSION_DOMAIN.to_vec();
        out.extend(postcard::to_allocvec(&wire).unwrap_or_default());
        out
    }

    /// Decode a statement body.
    ///
    /// # Errors
    ///
    /// [`SuccessionError::Malformed`] for a missing domain, bytes that are
    /// not the statement or not consumed whole, an unknown key purpose, or a
    /// key of a registered suite its decoder refuses.
    pub fn decode(body: &[u8]) -> Result<Self, SuccessionError> {
        let encoded = body
            .strip_prefix(SUCCESSION_DOMAIN)
            .ok_or(SuccessionError::Malformed)?;
        let (wire, rest): (WireStatement, &[u8]) =
            postcard::take_from_bytes(encoded).map_err(|_| SuccessionError::Malformed)?;
        if !rest.is_empty() {
            return Err(SuccessionError::Malformed);
        }
        let mut keys = Vec::new();
        for key in wire.keys {
            let purpose = KeyPurpose::from_wire(key.purpose).ok_or(SuccessionError::Malformed)?;
            if let Ok(alg) = SigAlg::try_from(key.alg) {
                let key = PublicKey::decode(alg, &key.public_key)
                    .map_err(|_| SuccessionError::Malformed)?;
                keys.push(AnchorKey { key, purpose });
            }
        }
        Ok(Self {
            subject: wire.subject,
            generation: wire.generation,
            keys,
        })
    }
}

/// A statement body with its signature set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSuccession {
    statement: Vec<u8>,
    signatures: SignatureSet,
}

impl SignedSuccession {
    /// Sign `statement` with each key and its 32 hedging bytes.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign`].
    pub fn sign(
        statement: &SuccessionStatement,
        signers: &[(&SigningKey, [u8; 32])],
    ) -> Result<Self, KeyError> {
        let body = statement.encode();
        let mut signatures = SignatureSet::default();
        for (key, rnd) in signers {
            signatures.sign(key, &body, rnd)?;
        }
        Ok(Self {
            statement: body,
            signatures,
        })
    }

    /// The binary form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = postcard::to_allocvec(&self.statement).unwrap_or_default();
        out.extend(self.signatures.encode().unwrap_or_default());
        out
    }

    /// Decode the binary form, which must be consumed whole.
    ///
    /// # Errors
    ///
    /// [`SuccessionError::Malformed`] for anything else.
    pub fn decode(bytes: &[u8]) -> Result<Self, SuccessionError> {
        let (statement, rest): (Vec<u8>, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| SuccessionError::Malformed)?;
        let signatures = SignatureSet::decode(rest).map_err(|_| SuccessionError::Malformed)?;
        Ok(Self {
            statement,
            signatures,
        })
    }

    /// The statement bytes.
    #[must_use]
    pub fn statement_bytes(&self) -> &[u8] {
        &self.statement
    }

    /// The signatures.
    #[must_use]
    pub const fn signatures(&self) -> &SignatureSet {
        &self.signatures
    }
}

/// A verifier's view of one trust anchor: its subject, the generation it
/// holds, and that generation's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    subject: Vec<u8>,
    generation: u64,
    keys: Vec<AnchorKey>,
}

impl TrustAnchor {
    /// An anchor as a client ships it or last stored it.
    #[must_use]
    pub const fn new(subject: Vec<u8>, generation: u64, keys: Vec<AnchorKey>) -> Self {
        Self {
            subject,
            generation,
            keys,
        }
    }

    /// The subject.
    #[must_use]
    pub fn subject(&self) -> &[u8] {
        &self.subject
    }

    /// The generation held.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The keys of the generation held.
    #[must_use]
    pub fn keys(&self) -> &[AnchorKey] {
        &self.keys
    }

    /// Verify a signed object of the subject under `row`: only keys that sign
    /// objects count.
    ///
    /// # Errors
    ///
    /// The [`SetRefusal`] of the first clause left uncovered.
    pub fn verify_object(
        &self,
        row: &PolicyRow,
        body: &[u8],
        signatures: &SignatureSet,
    ) -> Result<(), SetRefusal> {
        evaluate(&self.keys, row, body, signatures, Verification::Object)
    }

    /// Apply one signed statement. On success the anchor holds its
    /// generation and key set; on a refusal it is unchanged.
    ///
    /// # Errors
    ///
    /// The [`SuccessionError`] of the statement.
    pub fn apply(&mut self, row: &PolicyRow, signed: &[u8]) -> Result<(), SuccessionError> {
        if row.policy() == SigPolicy::Curve25519Legacy {
            return Err(SuccessionError::LegacyPolicy);
        }
        let signed = SignedSuccession::decode(signed)?;
        let statement = SuccessionStatement::decode(&signed.statement)?;
        if statement.subject != self.subject {
            return Err(SuccessionError::SubjectMismatch);
        }
        if statement.generation <= self.generation {
            return Err(SuccessionError::StaleGeneration);
        }
        if Some(statement.generation) != self.generation.checked_add(1) {
            return Err(SuccessionError::GenerationGap);
        }
        if statement.keys.is_empty() {
            return Err(SuccessionError::EmptyKeySet);
        }
        evaluate(
            &self.keys,
            row,
            &signed.statement,
            &signed.signatures,
            Verification::Succession,
        )
        .map_err(SuccessionError::Uncovered)?;
        self.generation = statement.generation;
        self.keys = statement.keys;
        Ok(())
    }

    /// Replay a chain of signed statements in order. The anchor keeps every
    /// generation reached before the first refusal.
    ///
    /// # Errors
    ///
    /// The first refusal; [`SuccessionError::LegacyPolicy`] under the legacy
    /// row even for an empty chain.
    pub fn replay<'a>(
        &mut self,
        row: &PolicyRow,
        chain: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(), SuccessionError> {
        if row.policy() == SigPolicy::Curve25519Legacy {
            return Err(SuccessionError::LegacyPolicy);
        }
        for signed in chain {
            self.apply(row, signed)?;
        }
        Ok(())
    }
}
