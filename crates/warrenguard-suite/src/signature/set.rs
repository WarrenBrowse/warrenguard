//! Signature sets (plan rule R3) and their evaluation against a policy row
//! (R14).
//!
//! A signed object carries a list of entries `{alg, key_id, sig}`, each over
//! `"warren/sigset/v1" || body`. The binary form is postcard: a varint count,
//! then per entry the suite id as a varint `u16`, the 8-byte key id and the
//! signature as a varint length and its bytes. The JSON form names the suite
//! by its text id. An entry of a suite this build does not know is kept and
//! ignored, so a set signed by a newer client still verifies on its known
//! entries; an entry with no suite at all is malformed (R18).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::keys::{Hedge, KeyError, KeyId, KeyPurpose, PublicKey, SigningKey};
use crate::{Family, PolicyRow, Requirement, SigAlg};

/// The domain every set entry signs under.
const SIGSET_DOMAIN: &[u8] = b"warren/sigset/v1";

/// The message an entry signs for `body`.
#[must_use]
pub fn bound_message(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGSET_DOMAIN.len() + body.len());
    out.extend_from_slice(SIGSET_DOMAIN);
    out.extend_from_slice(body);
    out
}

/// Why a set does not decode.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SetError {
    /// Bytes or JSON that are not a signature set.
    #[error("malformed signature set")]
    Malformed,
    /// An entry read from JSON under a text id this build does not know has
    /// no binary id to write.
    #[error("an entry of an unknown text id has no binary form")]
    NoBinaryForm,
}

/// The suite an entry names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EntryAlg {
    /// A registered suite.
    Known(SigAlg),
    /// A binary id this build does not know.
    UnknownId(u16),
    /// A JSON text id this build does not know.
    UnknownText(String),
}

impl EntryAlg {
    fn known(&self) -> Option<SigAlg> {
        match self {
            Self::Known(alg) => Some(*alg),
            Self::UnknownId(_) | Self::UnknownText(_) => None,
        }
    }
}

/// One signature of a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetEntry {
    /// The suite.
    pub alg: EntryAlg,
    /// The signer.
    pub key_id: KeyId,
    /// The signature over [`bound_message`].
    pub signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WireEntry {
    alg: u16,
    key_id: [u8; 8],
    signature: Vec<u8>,
}

/// An entry in its JSON form. `alg` absent, `null`, empty or not a string
/// makes the entry malformed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonSetEntry {
    /// The suite's text id.
    pub alg: Option<String>,
    /// The key id, 16 hex digits.
    pub key_id_hex: String,
    /// The signature in hex.
    pub sig_hex: String,
}

/// A list of signatures over one body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignatureSet {
    entries: Vec<SetEntry>,
}

impl SignatureSet {
    /// A set of `entries`.
    #[must_use]
    pub const fn from_entries(entries: Vec<SetEntry>) -> Self {
        Self { entries }
    }

    /// The entries, in their order.
    #[must_use]
    pub fn entries(&self) -> &[SetEntry] {
        &self.entries
    }

    /// Add a signature of `body` by `key`, hedged with `rnd`.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign`].
    pub fn sign(&mut self, key: &SigningKey, body: &[u8], rnd: &Hedge) -> Result<(), KeyError> {
        let signature = key.sign(&bound_message(body), rnd)?;
        self.entries.push(SetEntry {
            alg: EntryAlg::Known(key.alg()),
            key_id: key.public_key().key_id(),
            signature,
        });
        Ok(())
    }

    /// The binary form.
    ///
    /// # Errors
    ///
    /// [`SetError::NoBinaryForm`] for an entry read from JSON under an
    /// unknown text id.
    pub fn encode(&self) -> Result<Vec<u8>, SetError> {
        let wire = self.wire()?;
        postcard::to_allocvec(&wire).map_err(|_| SetError::Malformed)
    }

    fn wire(&self) -> Result<Vec<WireEntry>, SetError> {
        self.entries
            .iter()
            .map(|entry| {
                let alg = match &entry.alg {
                    EntryAlg::Known(alg) => alg.id(),
                    EntryAlg::UnknownId(id) => *id,
                    EntryAlg::UnknownText(_) => return Err(SetError::NoBinaryForm),
                };
                Ok(WireEntry {
                    alg,
                    key_id: entry.key_id.0,
                    signature: entry.signature.clone(),
                })
            })
            .collect()
    }

    /// Decode the binary form, which must be consumed whole.
    ///
    /// # Errors
    ///
    /// [`SetError::Malformed`] for anything else.
    pub fn decode(bytes: &[u8]) -> Result<Self, SetError> {
        let (set, rest) = Self::take(bytes)?;
        if rest.is_empty() {
            Ok(set)
        } else {
            Err(SetError::Malformed)
        }
    }

    /// Decode a set at the start of `bytes`, returning what follows.
    pub(crate) fn take(bytes: &[u8]) -> Result<(Self, &[u8]), SetError> {
        let (wire, rest): (Vec<WireEntry>, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| SetError::Malformed)?;
        let entries = wire
            .into_iter()
            .map(|entry| SetEntry {
                alg: SigAlg::try_from(entry.alg)
                    .map_or(EntryAlg::UnknownId(entry.alg), EntryAlg::Known),
                key_id: KeyId(entry.key_id),
                signature: entry.signature,
            })
            .collect();
        Ok((Self { entries }, rest))
    }

    /// The JSON form of the entries.
    #[must_use]
    pub fn to_json_entries(&self) -> Vec<JsonSetEntry> {
        self.entries
            .iter()
            .map(|entry| JsonSetEntry {
                alg: Some(match &entry.alg {
                    EntryAlg::Known(alg) => alg.text_id().to_owned(),
                    EntryAlg::UnknownId(id) => format!("unregistered_{id}"),
                    EntryAlg::UnknownText(text) => text.clone(),
                }),
                key_id_hex: hex::encode(entry.key_id.0),
                sig_hex: hex::encode(&entry.signature),
            })
            .collect()
    }

    /// A set from its JSON entries.
    ///
    /// # Errors
    ///
    /// [`SetError::Malformed`] for an entry with no suite, an empty one, a
    /// key id that is not 8 bytes of hex, or a signature that is not hex.
    pub fn from_json_entries(entries: &[JsonSetEntry]) -> Result<Self, SetError> {
        entries
            .iter()
            .map(|entry| {
                let text = entry.alg.as_deref().ok_or(SetError::Malformed)?;
                let alg = match SigAlg::from_text_id(text) {
                    Ok(alg) => EntryAlg::Known(alg),
                    Err(crate::SigAlgError::Empty) => return Err(SetError::Malformed),
                    Err(_) => EntryAlg::UnknownText(text.to_owned()),
                };
                let key_id: [u8; 8] = hex::decode(&entry.key_id_hex)
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(SetError::Malformed)?;
                let signature = hex::decode(&entry.sig_hex).map_err(|_| SetError::Malformed)?;
                Ok(SetEntry {
                    alg,
                    key_id: KeyId(key_id),
                    signature,
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self::from_entries)
    }
}

/// A key of an anchor and what it may sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorKey {
    /// The key.
    pub key: PublicKey,
    /// What it signs.
    pub purpose: KeyPurpose,
}

/// What a set is verified as: an object admits the keys that sign objects,
/// a succession statement every key of the anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// A document of the holder.
    Object,
    /// A succession statement.
    Succession,
}

impl Verification {
    const fn admits(self, purpose: KeyPurpose) -> bool {
        match self {
            Self::Object => matches!(purpose, KeyPurpose::Objects),
            Self::Succession => true,
        }
    }
}

/// Why a requirement went unmet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncoveredReason {
    /// No admitted signature would have met it.
    NoSignature,
    /// A signature of this suite that would have met it does not verify.
    BadSignature(SigAlg),
    /// A signature of this suite would have met it, and the row no longer
    /// accepts the suite.
    SuiteNotAccepted(SigAlg),
    /// A valid signature would have met it through this family, which the
    /// row retired.
    FamilyRetired(Family),
}

impl core::fmt::Display for UncoveredReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSignature => f.write_str("no_signature"),
            Self::BadSignature(alg) => write!(f, "bad_signature:{}", alg.text_id()),
            Self::SuiteNotAccepted(alg) => write!(f, "suite_not_accepted:{}", alg.text_id()),
            Self::FamilyRetired(family) => write!(f, "family_retired:{}", family.text_id()),
        }
    }
}

/// The first clause of the policy a set leaves uncovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("uncovered:{}:{reason}", requirement.text())]
pub struct SetRefusal {
    /// The requirement named.
    pub requirement: Requirement,
    /// Why it is unmet.
    pub reason: UncoveredReason,
}

/// Evaluate `set` over `body` against the keys of an anchor and a policy row.
///
/// An entry of an unknown suite, or by no admitted key of the anchor of its
/// suite, is ignored. An entry of a suite the row does not accept, or whose
/// signature fails, counts for nothing; a valid entry counts for its families
/// still in service. Each clause of the policy, in order, is met when one
/// counted entry meets every requirement of it. Otherwise the refusal names
/// the first requirement not met by the counted entry meeting the most (the
/// first on a tie, none if nothing counts), with the first reason that would
/// have met it among a retired family, a suite not accepted and a bad
/// signature, else no signature.
///
/// # Errors
///
/// The [`SetRefusal`] of the first clause left uncovered.
pub fn evaluate(
    anchor_keys: &[AnchorKey],
    row: &PolicyRow,
    body: &[u8],
    set: &SignatureSet,
    verification: Verification,
) -> Result<(), SetRefusal> {
    let message = bound_message(body);
    let mut counted: Vec<Vec<Family>> = Vec::new();
    let mut retired: Vec<Family> = Vec::new();
    let mut not_accepted: Vec<SigAlg> = Vec::new();
    let mut bad: Vec<SigAlg> = Vec::new();
    for entry in set.entries() {
        let Some(alg) = entry.alg.known() else {
            continue;
        };
        let Some(anchor_key) = anchor_keys.iter().find(|candidate| {
            candidate.key.alg() == alg
                && verification.admits(candidate.purpose)
                && candidate.key.key_id() == entry.key_id
        }) else {
            continue;
        };
        if !row.accepts(alg) {
            not_accepted.push(alg);
            continue;
        }
        if !anchor_key.key.verify(&message, &entry.signature) {
            bad.push(alg);
            continue;
        }
        counted.push(row.families_in_service(alg));
        retired.extend(alg.families().iter().copied().filter(|f| row.retires(*f)));
    }
    for clause in row.policy().clauses() {
        let met = |families: &[Family]| clause.iter().filter(|r| r.met_by(families)).count();
        if counted.iter().any(|families| met(families) == clause.len()) {
            continue;
        }
        let mut best: &[Family] = &[];
        let mut best_count = None;
        for families in &counted {
            let count = met(families);
            if best_count.is_none_or(|most| count > most) {
                best = families;
                best_count = Some(count);
            }
        }
        let Some(missing) = clause.iter().copied().find(|r| !r.met_by(best)) else {
            continue;
        };
        let reason = retired
            .iter()
            .find(|family| missing.met_by(&[**family]))
            .map(|family| UncoveredReason::FamilyRetired(*family))
            .or_else(|| {
                not_accepted
                    .iter()
                    .find(|alg| missing.met_by(&row.families_in_service(**alg)))
                    .map(|alg| UncoveredReason::SuiteNotAccepted(*alg))
            })
            .or_else(|| {
                bad.iter()
                    .find(|alg| missing.met_by(&row.families_in_service(**alg)))
                    .map(|alg| UncoveredReason::BadSignature(*alg))
            })
            .unwrap_or(UncoveredReason::NoSignature);
        return Err(SetRefusal {
            requirement: missing,
            reason,
        });
    }
    Ok(())
}
