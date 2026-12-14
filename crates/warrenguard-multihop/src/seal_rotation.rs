//! Rotating seal keys certified by the node key (docs/92).
//!
//! An exit draws its seal keys at random, keeps them in memory, and erases
//! them at a deadline; the node key certifies each set with one signature.
//! A client that verifies the statement against the node's identity key, as
//! the signed directory vouches for it, seals to the statement's keys in
//! place of the directory's, which derive from the node seed and so give no
//! forward secrecy against it. The party that carries the statement (an API)
//! cannot substitute a key: it holds no node key.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use warrenguard_suite::KemSuite;
use warrenguard_suite::frozen::{
    FROZEN_SIGNATURE_LEN, FrozenSignatureBytes, FrozenSigner, FrozenVerifier, frozen_verifying_key,
};

use crate::directory_chain_v3::{NodeDescriptorV3, TypedKey};

/// Context of a node certifying its rotating seal keys.
pub const WARREN_PKI_NODE_SEAL_ROTATION_V1: &[u8] = b"warren/multihop/v1/node-signs-seal-rotation";

/// How often an exit draws a new seal key set, in seconds.
pub const SEAL_ROTATION_PERIOD_SECS: u64 = 86_400;

/// The widest window a statement may cover: a set is certified for two
/// periods, so the set a client holds is still opened when the next one is
/// drawn.
pub const SEAL_ROTATION_MAX_WINDOW_SECS: u64 = 2 * SEAL_ROTATION_PERIOD_SECS;

/// Clock disagreement a client forgives at each end of the window.
pub const SEAL_ROTATION_CLOCK_SKEW_SECS: u64 = 300;

/// What a node certifies: its seal keys for a window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealRotationStatement {
    /// The node id the directory names.
    pub node_id: [u8; 16],
    /// The seal keys, encoded as [`NodeDescriptorV3::seal_keys`].
    pub seal_keys: Vec<TypedKey>,
    /// Start of the window, unix seconds.
    pub not_before: u64,
    /// End of the window, unix seconds.
    pub not_after: u64,
}

impl SealRotationStatement {
    /// The bytes the node key signs.
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = WARREN_PKI_NODE_SEAL_ROTATION_V1.to_vec();
        // Postcard writes into a growing Vec and cannot fail on these types.
        out.extend(postcard::to_stdvec(self).unwrap_or_default());
        out
    }
}

/// A statement with the node key's signature, as it travels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSealRotation {
    /// What the node certifies.
    pub statement: SealRotationStatement,
    /// The node key's signature over [`SealRotationStatement::signing_payload`].
    pub signature: FrozenSignatureBytes,
}

#[derive(Serialize, Deserialize)]
struct WireSigned {
    statement: SealRotationStatement,
    signature: Vec<u8>,
}

/// Why a seal rotation statement is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SealRotationError {
    /// The bytes are not a signed statement.
    #[error("malformed seal rotation statement")]
    Malformed,
    /// The statement names another node than the directory entry.
    #[error("seal rotation statement names another node")]
    NodeMismatch,
    /// The directory entry carries no identity key to verify with.
    #[error("node carries no identity key")]
    NoIdentity,
    /// The node key did not sign these bytes.
    #[error("seal rotation statement signature does not verify")]
    BadSignature,
    /// The window is empty or wider than [`SEAL_ROTATION_MAX_WINDOW_SECS`].
    #[error("seal rotation window is empty or too wide")]
    BadWindow,
    /// The window has not started.
    #[error("seal rotation statement is not valid yet")]
    NotYetValid,
    /// The window has ended.
    #[error("seal rotation statement has expired")]
    Expired,
    /// A key of a registered suite has another length than its registry's,
    /// or no registered suite is offered.
    #[error("seal rotation keys are inconsistent")]
    InconsistentSealKeys,
}

impl SealRotationError {
    /// The stable reason code the shared vectors name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::NodeMismatch => "node_mismatch",
            Self::NoIdentity => "no_identity",
            Self::BadSignature => "bad_signature",
            Self::BadWindow => "bad_window",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
            Self::InconsistentSealKeys => "inconsistent_seal_keys",
        }
    }
}

impl SignedSealRotation {
    /// Signs `statement` with the node key.
    #[must_use]
    pub fn sign(statement: SealRotationStatement, node_key: &impl FrozenSigner) -> Self {
        let signature = node_key.sign_frozen(&statement.signing_payload());
        Self {
            statement,
            signature,
        }
    }

    /// The transport encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(&WireSigned {
            statement: self.statement.clone(),
            signature: self.signature.to_vec(),
        })
        .unwrap_or_default()
    }

    /// Reads the transport encoding.
    ///
    /// # Errors
    ///
    /// [`SealRotationError::Malformed`] for bytes that are not a signed
    /// statement, trailing bytes included.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealRotationError> {
        let (wire, rest): (WireSigned, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| SealRotationError::Malformed)?;
        if !rest.is_empty() || wire.signature.len() != FROZEN_SIGNATURE_LEN {
            return Err(SealRotationError::Malformed);
        }
        let mut signature = [0; FROZEN_SIGNATURE_LEN];
        signature.copy_from_slice(&wire.signature);
        Ok(Self {
            statement: wire.statement,
            signature,
        })
    }

    /// `node` with the seal keys this statement certifies, when the node's
    /// identity key signed it and `now_unix_secs` falls in its window.
    ///
    /// # Errors
    ///
    /// A [`SealRotationError`] naming the first check that fails.
    pub fn apply_to(
        &self,
        node: &NodeDescriptorV3,
        now_unix_secs: u64,
    ) -> Result<NodeDescriptorV3, SealRotationError> {
        let statement = &self.statement;
        if statement.node_id != node.node_id {
            return Err(SealRotationError::NodeMismatch);
        }
        let identity = node
            .legacy_identity()
            .map_err(|_| SealRotationError::NoIdentity)?;
        let key = frozen_verifying_key(&identity).ok_or(SealRotationError::NoIdentity)?;
        if !key.verify_frozen(&statement.signing_payload(), &self.signature) {
            return Err(SealRotationError::BadSignature);
        }
        if statement.not_after <= statement.not_before
            || statement.not_after - statement.not_before > SEAL_ROTATION_MAX_WINDOW_SECS
        {
            return Err(SealRotationError::BadWindow);
        }
        if now_unix_secs.saturating_add(SEAL_ROTATION_CLOCK_SKEW_SECS) < statement.not_before {
            return Err(SealRotationError::NotYetValid);
        }
        if now_unix_secs
            >= statement
                .not_after
                .saturating_add(SEAL_ROTATION_CLOCK_SKEW_SECS)
        {
            return Err(SealRotationError::Expired);
        }
        let rotated = NodeDescriptorV3 {
            seal_keys: statement.seal_keys.clone(),
            ..node.clone()
        };
        let offered = statement
            .seal_keys
            .iter()
            .any(|key| KemSuite::try_from(key.id).is_ok());
        if !offered || rotated.seal_offer().is_empty() {
            return Err(SealRotationError::InconsistentSealKeys);
        }
        Ok(rotated)
    }
}

#[cfg(test)]
mod tests {
    use warrenguard_suite::frozen::{FrozenSigningKey, frozen_signing_key};
    use warrenguard_suite::{KemSuite, SigAlg};

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn node_key() -> FrozenSigningKey {
        frozen_signing_key(&[7; 32])
    }

    fn node(key: &FrozenSigningKey) -> NodeDescriptorV3 {
        NodeDescriptorV3 {
            node_id: [0x11; 16],
            identity_keys: vec![TypedKey {
                id: SigAlg::FROZEN_FORMATS.id(),
                public_key: key.frozen_public_key().to_vec(),
            }],
            seal_keys: vec![TypedKey {
                id: KemSuite::FROZEN_CLASSICAL.id(),
                public_key: vec![0xd1; KemSuite::FROZEN_CLASSICAL.public_key_len()],
            }],
            dns_disabled: false,
            asn: 0,
            country: "NL".to_owned(),
        }
    }

    fn rotated_keys() -> Vec<TypedKey> {
        vec![
            TypedKey {
                id: KemSuite::FROZEN_HYBRID.id(),
                public_key: vec![0xa2; KemSuite::FROZEN_HYBRID.public_key_len()],
            },
            TypedKey {
                id: KemSuite::FROZEN_CLASSICAL.id(),
                public_key: vec![0xa1; KemSuite::FROZEN_CLASSICAL.public_key_len()],
            },
        ]
    }

    fn statement(not_before: u64, not_after: u64) -> SealRotationStatement {
        SealRotationStatement {
            node_id: [0x11; 16],
            seal_keys: rotated_keys(),
            not_before,
            not_after,
        }
    }

    fn signed(not_before: u64, not_after: u64) -> SignedSealRotation {
        SignedSealRotation::sign(statement(not_before, not_after), &node_key())
    }

    #[test]
    fn a_statement_the_node_key_signed_replaces_the_directory_seal_keys() {
        let key = node_key();

        let rotated = signed(NOW - 10, NOW + SEAL_ROTATION_PERIOD_SECS)
            .apply_to(&node(&key), NOW)
            .expect("a statement the node signed applies");

        assert_eq!(rotated.seal_keys, rotated_keys());
        assert_eq!(
            rotated.seal_key(KemSuite::FROZEN_HYBRID),
            Some(&[0xa2; KemSuite::FROZEN_HYBRID.public_key_len()][..])
        );
        assert_eq!(rotated.identity_keys, node(&key).identity_keys);
    }

    #[test]
    fn a_statement_signed_by_another_key_is_refused() {
        let forged =
            SignedSealRotation::sign(statement(NOW - 10, NOW + 10), &frozen_signing_key(&[8; 32]));

        assert_eq!(
            forged.apply_to(&node(&node_key()), NOW),
            Err(SealRotationError::BadSignature),
            "an API that relays the statement must not be able to choose the key"
        );
    }

    #[test]
    fn a_statement_whose_keys_were_changed_after_signing_is_refused() {
        let mut tampered = signed(NOW - 10, NOW + 10);
        tampered.statement.seal_keys[1].public_key[0] ^= 1;

        assert_eq!(
            tampered.apply_to(&node(&node_key()), NOW),
            Err(SealRotationError::BadSignature)
        );
    }

    #[test]
    fn a_statement_for_another_node_is_refused() {
        let mut other = statement(NOW - 10, NOW + 10);
        other.node_id = [0x22; 16];
        let signed = SignedSealRotation::sign(other, &node_key());

        assert_eq!(
            signed.apply_to(&node(&node_key()), NOW),
            Err(SealRotationError::NodeMismatch)
        );
    }

    #[test]
    fn the_window_is_held_with_the_clock_skew_allowance_at_both_ends() {
        let node = node(&node_key());
        let stmt = signed(NOW, NOW + SEAL_ROTATION_PERIOD_SECS);

        assert_eq!(
            stmt.apply_to(&node, NOW - SEAL_ROTATION_CLOCK_SKEW_SECS - 1),
            Err(SealRotationError::NotYetValid)
        );
        assert!(
            stmt.apply_to(&node, NOW - SEAL_ROTATION_CLOCK_SKEW_SECS)
                .is_ok()
        );
        let end = NOW + SEAL_ROTATION_PERIOD_SECS;
        assert!(
            stmt.apply_to(&node, end + SEAL_ROTATION_CLOCK_SKEW_SECS - 1)
                .is_ok()
        );
        assert_eq!(
            stmt.apply_to(&node, end + SEAL_ROTATION_CLOCK_SKEW_SECS),
            Err(SealRotationError::Expired)
        );
    }

    #[test]
    fn a_window_wider_than_two_periods_or_empty_is_refused() {
        let node = node(&node_key());

        assert_eq!(
            signed(NOW, NOW + SEAL_ROTATION_MAX_WINDOW_SECS + 1).apply_to(&node, NOW),
            Err(SealRotationError::BadWindow),
            "a long window would let a seed-holding forger keep a key alive"
        );
        assert!(
            signed(NOW, NOW + SEAL_ROTATION_MAX_WINDOW_SECS)
                .apply_to(&node, NOW)
                .is_ok()
        );
        assert_eq!(
            signed(NOW, NOW).apply_to(&node, NOW),
            Err(SealRotationError::BadWindow)
        );
    }

    #[test]
    fn a_key_of_the_wrong_length_or_no_known_suite_is_refused() {
        let node = node(&node_key());
        let mut short = statement(NOW - 10, NOW + 10);
        short.seal_keys[0].public_key.pop();
        let mut unknown = statement(NOW - 10, NOW + 10);
        unknown.seal_keys = vec![TypedKey {
            id: 0x7fff,
            public_key: vec![1; 32],
        }];

        for stmt in [short, unknown] {
            assert_eq!(
                SignedSealRotation::sign(stmt, &node_key()).apply_to(&node, NOW),
                Err(SealRotationError::InconsistentSealKeys)
            );
        }
    }

    #[test]
    fn the_transport_encoding_round_trips_and_refuses_trailing_bytes() {
        let stmt = signed(NOW - 10, NOW + 10);
        let bytes = stmt.to_bytes();

        assert_eq!(SignedSealRotation::from_bytes(&bytes), Ok(stmt));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            SignedSealRotation::from_bytes(&longer),
            Err(SealRotationError::Malformed)
        );
        assert_eq!(
            SignedSealRotation::from_bytes(&bytes[..bytes.len() - 1]),
            Err(SealRotationError::Malformed)
        );
    }

    #[test]
    fn the_signing_payload_is_the_context_then_the_postcard_statement() {
        let stmt = statement(1, 2);
        let payload = stmt.signing_payload();

        assert!(payload.starts_with(WARREN_PKI_NODE_SEAL_ROTATION_V1));
        assert_eq!(
            &payload[WARREN_PKI_NODE_SEAL_ROTATION_V1.len()..],
            postcard::to_stdvec(&stmt).unwrap().as_slice()
        );
    }
}
