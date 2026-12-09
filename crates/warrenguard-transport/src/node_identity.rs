//! The identity a client requires the node it dials to prove in band: the
//! node proof `/v2` (`warrenguard_tls::node_proof`).
//!
//! The engine knows no directory. A deployer that reads a node's identity
//! key set from a document it verified hands it here, with the policy row a
//! node identity must cover, and the client then refuses that node unless it
//! proves the set on the very connection the client dialed, before the setup
//! reply is read or any data sent. A client given no identity reads no proof,
//! which keeps a node that predates the proof dialable.
//!
//! Behind the `node-proof` feature, so a datapath build that never verifies a
//! node links no signature backend. Without it the supervisor's book is
//! empty and every node is dialed as before.

#[cfg(all(test, feature = "node-proof"))]
pub(crate) use with_proof::test_keys;
#[cfg(feature = "node-proof")]
pub use with_proof::{NodeIdentities, NodeIdentity};
#[cfg(not(feature = "node-proof"))]
pub(crate) use without_proof::NodeIdentities;

#[cfg(feature = "node-proof")]
mod with_proof {
    use std::collections::HashMap;
    use std::time::Duration;

    use quinn::Connection;
    use warrenguard_suite::PolicyRow;
    use warrenguard_suite::signature::AnchorKey;
    use warrenguard_tls::node_proof::{NodeProofError, receive_node_proof};

    use crate::multihop::{MultiHopClient, MultiHopError};

    /// How long each proof stream may take to arrive, the bound the `/v1`
    /// relay proof has too.
    const NODE_PROOF_TIMEOUT: Duration = Duration::from_secs(5);

    /// A node's identity key set and the policy row its proof must cover.
    #[derive(Clone)]
    pub struct NodeIdentity {
        keys: Vec<AnchorKey>,
        row: PolicyRow,
        timeout: Duration,
    }

    impl NodeIdentity {
        /// The identity `keys` form under `row`, as the deployer's verified
        /// directory names them.
        #[must_use]
        pub fn new(keys: Vec<AnchorKey>, row: PolicyRow) -> Self {
            Self {
                keys,
                row,
                timeout: NODE_PROOF_TIMEOUT,
            }
        }

        /// The same identity with a shorter wait, so a test of a silent node
        /// does not pay the real bound in wall-clock time.
        #[cfg(test)]
        pub(crate) fn with_timeout(mut self, timeout: Duration) -> Self {
            self.timeout = timeout;
            self
        }

        /// Read the node's proof on `conn` and verify it against this
        /// identity. The connection is closed on any refusal, and a
        /// connection the node already closed keeps its close code, so a
        /// drained node still reads as a refusal the caller reselects on.
        pub(crate) async fn require_proof(&self, conn: &Connection) -> Result<(), MultiHopError> {
            let Err(error) = receive_node_proof(conn, &self.keys, &self.row, self.timeout).await
            else {
                return Ok(());
            };
            if let Some(close) = conn.close_reason() {
                return Err(MultiHopError::SetupClosed(close));
            }
            conn.close(quinn::VarInt::from_u32(0), b"node identity proof failed");
            Err(MultiHopError::RelayIdentity(match error {
                NodeProofError::Missing | NodeProofError::Stream => "node proof /v2 not received",
                NodeProofError::Malformed => "malformed node proof /v2",
                NodeProofError::Refused(_) => "node proof /v2 does not cover the node identity",
                NodeProofError::BindingUnavailable | NodeProofError::Sign => {
                    "node proof /v2 not verifiable on this connection"
                }
            }))
        }
    }

    /// The node key set of `seed` and its identity, for the loopback tests
    /// of the client and the supervisor.
    #[cfg(test)]
    pub(crate) mod test_keys {
        use std::time::Duration;

        use warrenguard_suite::signature::{
            AnchorKey, HolderSeed, KeyClass, KeyPurpose, SigningKey,
        };
        use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

        use super::NodeIdentity;

        /// Long enough for a loopback proof, short enough that a refused
        /// silent node costs the suite little.
        const PROOF_WAIT: Duration = Duration::from_millis(400);

        pub(crate) fn node_key(seed: u8) -> SigningKey {
            SigningKey::derive(
                &HolderSeed::from_bytes([seed; 32]),
                KeyClass::new("node").expect("a class"),
                SigAlg::WALLET,
                KeyPurpose::Objects,
            )
            .expect("a node key")
        }

        pub(crate) fn identity_of(seed: u8) -> NodeIdentity {
            let row = PolicyRow::new(
                SigPolicy::Hybrid,
                vec![SigAlg::WALLET],
                vec![SigAlg::WALLET],
                vec![],
            )
            .expect("a hybrid row");
            NodeIdentity::new(
                vec![AnchorKey {
                    key: node_key(seed).public_key().clone(),
                    purpose: KeyPurpose::Objects,
                }],
                row,
            )
            .with_timeout(PROOF_WAIT)
        }
    }

    // Public keys only, yet a key in a log is still a key in a log.
    impl std::fmt::Debug for NodeIdentity {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NodeIdentity")
                .field("keys", &self.keys.len())
                .finish_non_exhaustive()
        }
    }

    /// The node identities a supervisor requires, by the relay id of the
    /// descriptor it dials. A relay absent from the book is dialed as before.
    #[derive(Clone, Debug, Default)]
    pub struct NodeIdentities {
        by_relay: HashMap<[u8; 16], NodeIdentity>,
    }

    impl NodeIdentities {
        /// An empty book: no node is asked for a proof.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Require `identity` from the node whose descriptor carries
        /// `relay_id`.
        pub fn insert(&mut self, relay_id: [u8; 16], identity: NodeIdentity) {
            self.by_relay.insert(relay_id, identity);
        }

        /// The identity required from the node `relay_id` names, if any.
        #[must_use]
        pub fn get(&self, relay_id: &[u8; 16]) -> Option<&NodeIdentity> {
            self.by_relay.get(relay_id)
        }

        /// Whether no node is asked for a proof.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.by_relay.is_empty()
        }

        /// `client`, asked for the identity of the node `relay_id` names when
        /// the book holds one.
        pub(crate) fn bind(&self, client: MultiHopClient, relay_id: &[u8; 16]) -> MultiHopClient {
            match self.get(relay_id) {
                Some(identity) => client.with_node_identity(identity.clone()),
                None => client,
            }
        }
    }
}

#[cfg(not(feature = "node-proof"))]
mod without_proof {
    use crate::multihop::MultiHopClient;

    /// A build without the node proof requires no identity of any node. A
    /// field, so it is built the one way the `node-proof` book is.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct NodeIdentities {
        _none: (),
    }

    impl NodeIdentities {
        pub(crate) fn bind(&self, client: MultiHopClient, _relay_id: &[u8; 16]) -> MultiHopClient {
            client
        }
    }
}
