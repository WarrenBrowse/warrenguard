//! The in-band node identity proof `/v2` (plan rules R16 and R17).
//!
//! A node's TLS key stays Ed25519 until rustls verifies post-quantum raw
//! keys, so the TLS layer alone cannot carry the node's hybrid identity. The
//! node therefore proves it in band, on every connection and in every mode
//! (raw public key and X.509 cover domain alike): it signs, with its
//! identity key set, a value exported from this connection's TLS session
//! under a label of its own. The legacy node key keeps one role, the TLS
//! key, and carries no trust: a peer that pins it and receives no valid
//! proof refuses the node.
//!
//! The proof rides a server-initiated bidirectional stream, like the `/v1`
//! cover-domain proof of [`crate::auth`]. A node that also serves `/v1`
//! clients in cover-domain mode sends the `/v1` proof first, on its own
//! stream, then this one, so a client that predates `/v2` reads exactly
//! what it always read. A client reading `/v2` skips one `/v1` proof.
//!
//! Wire: [`NODE_PROOF_VERSION`] then the encoded signature set over
//! [`NODE_PROOF_CONTEXT`] and the exported value.

use std::time::Duration;

use warrenguard_suite::PolicyRow;
use warrenguard_suite::signature::{
    AnchorKey, Hedge, KeyError, SetError, SetRefusal, SignatureSet, SigningKey, Verification,
    evaluate,
};

use crate::auth::CHANNEL_BINDING_LEN;

/// Exporter label of the value the `/v2` proof signs. Its own label, so a
/// `/v1` relay signature and a `/v2` node proof never sign the same bytes.
/// Frozen wire: a change mints a new label.
pub const NODE_PROOF_EXPORTER_LABEL: &[u8] = b"warrenguard in-band node proof v2";

/// Domain separation of the signed message. Frozen wire.
pub const NODE_PROOF_CONTEXT: &[u8] = b"warrenguard/inband-node-proof/v2";

/// First byte of the wire form. The `/v1` cover-domain proof opens with 1.
pub const NODE_PROOF_VERSION: u8 = 2;

/// First byte of the `/v1` cover-domain proof a node may send before this
/// one, and the only other proof a reader skips.
const LEGACY_PROOF_VERSION: u8 = 1;

/// Largest wire form a reader buffers: a composite signature set is under
/// 4 KiB, and a key set may carry a few suites during a migration.
pub const MAX_NODE_PROOF_LEN: usize = 16 * 1024;

/// Server-initiated streams a reader accepts before giving up: the `/v1`
/// proof, then this one.
const PROOF_STREAMS: usize = 2;

/// Length of the random hedge a signer draws.
pub const NODE_PROOF_HEDGE_LEN: usize = core::mem::size_of::<Hedge>();

/// The exported value of one connection.
pub type NodeProofBinding = [u8; CHANNEL_BINDING_LEN];

/// Why a node proof is refused or could not be produced. Carries no key
/// and no byte of the proof.
#[derive(Debug, thiserror::Error)]
pub enum NodeProofError {
    /// The TLS session refused to export the value (handshake incomplete).
    #[error("node proof: the TLS session exports no value")]
    BindingUnavailable,
    /// No proof stream arrived before the deadline, or the node sent only a
    /// `/v1` proof.
    #[error("node proof: none received")]
    Missing,
    /// The wire form is not a `/v2` proof.
    #[error("node proof: malformed")]
    Malformed,
    /// The signature set does not cover the node's policy row over this
    /// connection's value.
    #[error("node proof: {0}")]
    Refused(SetRefusal),
    /// The signer could not sign.
    #[error("node proof: signing failed")]
    Sign,
    /// The stream broke while sending or reading.
    #[error("node proof: stream closed")]
    Stream,
}

impl From<KeyError> for NodeProofError {
    fn from(_: KeyError) -> Self {
        Self::Sign
    }
}

impl From<SetError> for NodeProofError {
    fn from(_: SetError) -> Self {
        Self::Malformed
    }
}

/// The value both peers export from this connection under
/// [`NODE_PROOF_EXPORTER_LABEL`].
///
/// # Errors
///
/// [`NodeProofError::BindingUnavailable`] when the session cannot export.
pub fn node_proof_binding(conn: &quinn::Connection) -> Result<NodeProofBinding, NodeProofError> {
    let mut out = [0u8; CHANNEL_BINDING_LEN];
    conn.export_keying_material(&mut out, NODE_PROOF_EXPORTER_LABEL, b"")
        .map_err(|_| NodeProofError::BindingUnavailable)?;
    Ok(out)
}

/// The signed message: [`NODE_PROOF_CONTEXT`] then the exported value.
/// Fixed length, so no length prefix.
#[must_use]
pub fn node_proof_message(binding: &NodeProofBinding) -> Vec<u8> {
    let mut msg = Vec::with_capacity(NODE_PROOF_CONTEXT.len() + CHANNEL_BINDING_LEN);
    msg.extend_from_slice(NODE_PROOF_CONTEXT);
    msg.extend_from_slice(binding);
    msg
}

/// The wire form of the proof `keys` sign over `binding`.
///
/// # Errors
///
/// [`NodeProofError::Sign`] when a key cannot sign, `Malformed` when the set
/// cannot be encoded.
pub fn sign_node_proof(
    keys: &[(&SigningKey, Hedge)],
    binding: &NodeProofBinding,
) -> Result<Vec<u8>, NodeProofError> {
    let message = node_proof_message(binding);
    let mut set = SignatureSet::default();
    for (key, hedge) in keys {
        set.sign(key, &message, hedge)?;
    }
    let mut wire = vec![NODE_PROOF_VERSION];
    wire.extend_from_slice(&set.encode()?);
    Ok(wire)
}

/// Verify a wire proof against the node's identity key set, as its signed
/// descriptor names it, and the policy row of node identities.
///
/// # Errors
///
/// `Malformed` for anything that is not a `/v2` proof, `Refused` when the
/// set leaves the row uncovered over this connection's value.
pub fn verify_node_proof(
    identity: &[AnchorKey],
    row: &PolicyRow,
    binding: &NodeProofBinding,
    wire: &[u8],
) -> Result<(), NodeProofError> {
    let Some((&NODE_PROOF_VERSION, encoded)) = wire.split_first() else {
        return Err(NodeProofError::Malformed);
    };
    let set = SignatureSet::decode(encoded)?;
    evaluate(
        identity,
        row,
        &node_proof_message(binding),
        &set,
        Verification::Object,
    )
    .map_err(NodeProofError::Refused)
}

/// Node side: export this connection's value, sign it, and send the proof
/// on a server-initiated bidirectional stream.
///
/// Call it at the point the node already proves itself (after the peer
/// showed it is a client), so a prober sees no proof stream. Returns the
/// finished stream, so a node about to refuse the peer can wait for its
/// acknowledgement before closing.
///
/// # Errors
///
/// Any [`NodeProofError`] of the export, the signature or the stream.
pub async fn send_node_proof(
    conn: &quinn::Connection,
    keys: &[(&SigningKey, Hedge)],
) -> Result<quinn::SendStream, NodeProofError> {
    let wire = sign_node_proof(keys, &node_proof_binding(conn)?)?;
    let (mut send, _recv) = conn.open_bi().await.map_err(|_| NodeProofError::Stream)?;
    send.write_all(&wire)
        .await
        .map_err(|_| NodeProofError::Stream)?;
    send.finish().map_err(|_| NodeProofError::Stream)?;
    Ok(send)
}

/// Peer side: accept the node's proof streams, skip one `/v1` proof, and
/// verify the `/v2` proof against `identity` over this connection's value.
/// Fails closed: no proof, a `/v1` proof alone, or a proof made for another
/// connection is refused.
///
/// # Errors
///
/// [`NodeProofError::Missing`] when no `/v2` proof arrives within `timeout`
/// for each stream, otherwise the error of [`verify_node_proof`].
pub async fn receive_node_proof(
    conn: &quinn::Connection,
    identity: &[AnchorKey],
    row: &PolicyRow,
    timeout: Duration,
) -> Result<(), NodeProofError> {
    let binding = node_proof_binding(conn)?;
    for _ in 0..PROOF_STREAMS {
        let (mut send, mut recv) = tokio::time::timeout(timeout, conn.accept_bi())
            .await
            .map_err(|_| NodeProofError::Missing)?
            .map_err(|_| NodeProofError::Missing)?;
        let _ = send.finish();
        let wire = tokio::time::timeout(timeout, recv.read_to_end(MAX_NODE_PROOF_LEN))
            .await
            .map_err(|_| NodeProofError::Missing)?
            .map_err(|_| NodeProofError::Malformed)?;
        if wire.first() == Some(&LEGACY_PROOF_VERSION) {
            continue;
        }
        return verify_node_proof(identity, row, &binding, &wire);
    }
    Err(NodeProofError::Missing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use warrenguard_suite::SigAlg;
    use warrenguard_suite::SigPolicy;
    use warrenguard_suite::signature::{HolderSeed, KeyClass, KeyPurpose};

    fn node_key(byte: u8) -> SigningKey {
        SigningKey::derive(
            &HolderSeed::from_bytes([byte; 32]),
            KeyClass::new("node").expect("a class"),
            SigAlg::WALLET,
            KeyPurpose::Objects,
        )
        .expect("a node key")
    }

    fn identity(key: &SigningKey) -> Vec<AnchorKey> {
        vec![AnchorKey {
            key: key.public_key().clone(),
            purpose: KeyPurpose::Objects,
        }]
    }

    fn row() -> PolicyRow {
        PolicyRow::new(
            SigPolicy::Hybrid,
            vec![SigAlg::WALLET],
            vec![SigAlg::WALLET],
            vec![],
        )
        .expect("a hybrid row")
    }

    #[test]
    fn the_labels_are_frozen_and_distinct_from_v1() {
        assert_eq!(
            NODE_PROOF_EXPORTER_LABEL,
            b"warrenguard in-band node proof v2"
        );
        assert_eq!(NODE_PROOF_CONTEXT, b"warrenguard/inband-node-proof/v2");
        assert_ne!(
            NODE_PROOF_EXPORTER_LABEL,
            crate::auth::CLIENT_AUTH_EXPORTER_LABEL
        );
        assert_ne!(NODE_PROOF_CONTEXT, crate::auth::RELAY_AUTH_CONTEXT_V1);
        assert_eq!(NODE_PROOF_VERSION, 2);
    }

    #[test]
    fn a_proof_verifies_for_its_binding_and_its_key_set_only() {
        let key = node_key(7);
        let binding = [0x11; CHANNEL_BINDING_LEN];
        let wire = sign_node_proof(&[(&key, [3; NODE_PROOF_HEDGE_LEN])], &binding).expect("signs");
        assert!(verify_node_proof(&identity(&key), &row(), &binding, &wire).is_ok());
        assert!(matches!(
            verify_node_proof(&identity(&key), &row(), &[0x12; CHANNEL_BINDING_LEN], &wire),
            Err(NodeProofError::Refused(_))
        ));
        assert!(matches!(
            verify_node_proof(&identity(&node_key(8)), &row(), &binding, &wire),
            Err(NodeProofError::Refused(_))
        ));
    }

    #[test]
    fn a_v1_or_truncated_wire_is_malformed() {
        let binding = [0x11; CHANNEL_BINDING_LEN];
        let key = node_key(7);
        assert!(matches!(
            verify_node_proof(&identity(&key), &row(), &binding, &[]),
            Err(NodeProofError::Malformed)
        ));
        let mut v1 = vec![LEGACY_PROOF_VERSION];
        v1.extend_from_slice(&[0; 64]);
        assert!(matches!(
            verify_node_proof(&identity(&key), &row(), &binding, &v1),
            Err(NodeProofError::Malformed)
        ));
        let wire = sign_node_proof(&[(&key, [3; NODE_PROOF_HEDGE_LEN])], &binding).expect("signs");
        assert!(
            verify_node_proof(&identity(&key), &row(), &binding, &wire[..wire.len() - 1]).is_err()
        );
    }

    #[test]
    fn an_empty_set_covers_nothing() {
        let binding = [0x11; CHANNEL_BINDING_LEN];
        let wire = sign_node_proof(&[], &binding).expect("an empty set encodes");
        assert!(matches!(
            verify_node_proof(&identity(&node_key(7)), &row(), &binding, &wire),
            Err(NodeProofError::Refused(_))
        ));
    }
}
