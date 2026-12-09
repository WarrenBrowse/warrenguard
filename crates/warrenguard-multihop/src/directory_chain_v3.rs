//! The multi-hop directory chain `/v3`: the root certifies the operational
//! key set, and the operational key set vouches for every node, each link a
//! signature set under a policy row (plan rules R3, R5, R14) instead of one
//! Ed25519 signature.
//!
//! # What each link signs
//!
//! Every payload is a context string followed by postcard; keys travel as
//! `{id: u16, public_key: bytes}` with the id of their registry (`SigAlg`
//! for an identity key, `KemSuite` for a seal key), so an algorithm the
//! reader does not know is still covered and simply not used.
//!
//! - [`WARREN_PKI_ROOT_OPERATIONAL_V3`] `|| {keys}`: the operational key set
//!   the root certifies. It may hold a [`SigAlg::FROZEN_FORMATS`] key: the
//!   operational key of the `/v1` and `/v2` descriptors, which a node's
//!   per-descriptor Ed25519 signatures still verify against, so a consumer
//!   that re-verifies a descriptor at dial time reads the same key from a
//!   chain both signature families vouch for.
//! - [`WARREN_PKI_OPERATIONAL_RELAY_V3`] `|| {node_id, identity_keys}`.
//! - [`WARREN_PKI_OPERATIONAL_EXIT_V3`] `|| {node_id, identity_keys,
//!   dns_disabled, seal_keys}`: the exit's seal key list of rule R6, so the
//!   suite a client seals with is read from a list the operational key set
//!   signed, never from a field beside it.
//! - [`WARREN_PKI_OPERATIONAL_NODE_V3`] `|| {node_id, identity_keys, asn,
//!   country}`: the node attestation.
//! - [`WARREN_PKI_OPERATIONAL_NODE_LIST_V3`] `|| {digests}`: the one
//!   operational signature over the node list. A node's digest is SHA-256
//!   of postcard `{relay, exit, attestation}` over its three payloads; the
//!   list holds the digests in ascending byte order, so a server may reorder
//!   the nodes it serves and may leave some out (naming their digests)
//!   without breaking the signature.
//!
//! # Why one signature over the list
//!
//! A composite signature of the anchor suite is up to 4731 bytes. Three per
//! node, as the `/v2` chain has, cost about 28 KB of hex per node, which
//! puts a directory of 200 exits in megabytes; one signature over the list
//! costs 32 bytes per node. Measured and decided under decision D9
//! (warren-contract `examples/directory_v3_size.rs`).
//!
//! Verification runs when a directory is fetched, never per packet: a
//! directory costs three signature-set verifications (server envelope,
//! operational certificate, node list) whatever the fleet size, plus one
//! SHA-256 per node.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use warrenguard_suite::frozen::{FrozenVerifyingKey, frozen_verifying_key};
use warrenguard_suite::seal::kdf;
use warrenguard_suite::signature::{
    AnchorKey, Hedge, KeyError, KeyPurpose, PublicKey, SetRefusal, SignatureSet, SigningKey,
    TrustAnchor, Verification, evaluate,
};
use warrenguard_suite::{KemSuite, PolicyRow, SigAlg};

use crate::exit_descriptor::{ExitDescriptorSigned, MLKEM768_ENCAPS_KEY_LEN};
use crate::relay::RelayDescriptorSigned;

/// An identity key of the frozen formats, as the `/v1` and `/v2` handshakes
/// pin it.
pub type FrozenIdentityKey = [u8; SigAlg::FROZEN_FORMATS.public_key_len()];

/// A classical seal key, as the frozen exit descriptors carry it.
pub type FrozenClassicalSealKey = [u8; KemSuite::FROZEN_CLASSICAL.public_key_len()];

/// Length of the post-quantum half of a frozen hybrid seal key, the part
/// the `/v2` exit descriptor carries in a field of its own: the hybrid key
/// is that half followed by the classical key.
const FROZEN_POST_QUANTUM_HALF_LEN: usize =
    KemSuite::FROZEN_HYBRID.public_key_len() - KemSuite::FROZEN_CLASSICAL.public_key_len();

// The descriptor's own length constant and the registry's must name one
// length, or a `/v2` exit would split into a `/v3` key of another size.
const _: () = assert!(FROZEN_POST_QUANTUM_HALF_LEN == MLKEM768_ENCAPS_KEY_LEN);

/// Context of the root certifying the operational key set.
pub const WARREN_PKI_ROOT_OPERATIONAL_V3: &[u8] = b"warren/multihop/v3/root-signs-operational";
/// Context of a node's relay descriptor.
pub const WARREN_PKI_OPERATIONAL_RELAY_V3: &[u8] = b"warren/multihop/v3/operational-signs-relay";
/// Context of a node's exit descriptor.
pub const WARREN_PKI_OPERATIONAL_EXIT_V3: &[u8] = b"warren/multihop/v3/operational-signs-exit";
/// Context of a node's attestation.
pub const WARREN_PKI_OPERATIONAL_NODE_V3: &[u8] = b"warren/multihop/v3/operational-signs-node";
/// Context of the operational signature over the node list.
pub const WARREN_PKI_OPERATIONAL_NODE_LIST_V3: &[u8] =
    b"warren/multihop/v3/operational-signs-node-list";

/// Length of a node digest.
pub const NODE_DIGEST_LEN: usize = 32;

/// A node digest: SHA-256 over the node's three payloads.
pub type NodeDigest = [u8; NODE_DIGEST_LEN];

/// A key named by the number of its registry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TypedKey {
    /// The registry id (`SigAlg` for an identity key, `KemSuite` for a seal
    /// key).
    pub id: u16,
    /// The encoded public key.
    pub public_key: Vec<u8>,
}

/// Why a `/v3` chain does not verify.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ChainV3Error {
    /// The root's signatures over the operational key set leave the policy
    /// uncovered.
    #[error("operational certificate: {0}")]
    OperationalCertificate(SetRefusal),
    /// The certified operational key set holds a key its suite's decoder
    /// refuses.
    #[error("operational key set holds a malformed key")]
    MalformedOperationalKey,
    /// The operational signatures over the node list leave the policy
    /// uncovered.
    #[error("node list: {0}")]
    NodeList(SetRefusal),
    /// A node appears twice in the list.
    #[error("a node appears twice in the node list")]
    DuplicateNode,
    /// A `/v2` descriptor pair names two nodes (another id or another
    /// identity key on the relay and the exit side).
    #[error("relay and exit descriptors name two different nodes")]
    NodeMismatch,
    /// A node carries no identity key the `/v1` and `/v2` handshakes pin.
    #[error("node carries no legacy identity key")]
    NoLegacyIdentity,
    /// A node's seal keys disagree with each other or with their registry
    /// length.
    #[error("node seal keys are inconsistent")]
    InconsistentSealKeys,
    /// The signing backend refused.
    #[error("signing failed: {0}")]
    Signing(KeyError),
}

#[derive(Serialize)]
struct WireKeys<'a> {
    keys: &'a [TypedKey],
}

#[derive(Serialize)]
struct WireRelay<'a> {
    node_id: [u8; 16],
    identity_keys: &'a [TypedKey],
}

#[derive(Serialize)]
struct WireExit<'a> {
    node_id: [u8; 16],
    identity_keys: &'a [TypedKey],
    dns_disabled: bool,
    seal_keys: &'a [TypedKey],
}

#[derive(Serialize)]
struct WireAttestation<'a> {
    node_id: [u8; 16],
    identity_keys: &'a [TypedKey],
    asn: u32,
    country: &'a str,
}

#[derive(Serialize)]
struct WireNode<'a> {
    relay: &'a [u8],
    exit: &'a [u8],
    attestation: &'a [u8],
}

#[derive(Serialize)]
struct WireNodeList<'a> {
    digests: &'a [NodeDigest],
}

fn with_context<T: Serialize>(context: &[u8], value: &T) -> Vec<u8> {
    let mut out = context.to_vec();
    // Postcard writes into a growing Vec and cannot fail on these types.
    out.extend(postcard::to_stdvec(value).unwrap_or_default());
    out
}

/// The payload the root signs to certify `keys` as the operational key set.
#[must_use]
pub fn operational_cert_v3_payload(keys: &[TypedKey]) -> Vec<u8> {
    with_context(WARREN_PKI_ROOT_OPERATIONAL_V3, &WireKeys { keys })
}

/// The payload of the operational signature over a node list, the digests
/// sorted in ascending order.
#[must_use]
pub fn node_list_v3_payload(digests: &[NodeDigest]) -> Vec<u8> {
    let mut sorted = digests.to_vec();
    sorted.sort_unstable();
    with_context(
        WARREN_PKI_OPERATIONAL_NODE_LIST_V3,
        &WireNodeList { digests: &sorted },
    )
}

/// What the `/v3` chain vouches for about one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDescriptorV3 {
    /// The 16-byte node id: the relay id and the exit id.
    pub node_id: [u8; 16],
    /// The node's identity key set.
    pub identity_keys: Vec<TypedKey>,
    /// The seal suites the exit offers with their keys, strongest first.
    pub seal_keys: Vec<TypedKey>,
    /// The exit refuses to resolve DNS for client traffic.
    pub dns_disabled: bool,
    /// Autonomous System number, `0` when unknown.
    pub asn: u32,
    /// ISO 3166-1 alpha-2 country code.
    pub country: String,
}

impl NodeDescriptorV3 {
    /// The node as the `/v2` chain describes it: the relay and exit
    /// descriptors of one node, its AS and its country.
    ///
    /// # Errors
    ///
    /// [`ChainV3Error::NodeMismatch`] when the relay and the exit carry
    /// another id or another identity key, [`ChainV3Error::InconsistentSealKeys`]
    /// for an ML-KEM key of the wrong length.
    pub fn from_v2(
        relay: &RelayDescriptorSigned,
        exit: &ExitDescriptorSigned,
        asn: u32,
        country: &str,
    ) -> Result<Self, ChainV3Error> {
        if relay.relay_id != *exit.exit_id.as_bytes()
            || relay.relay_ed25519_pubkey != exit.exit_ed25519_pubkey
        {
            return Err(ChainV3Error::NodeMismatch);
        }
        let classical = exit.exit_x25519_multihop_pubkey.to_vec();
        let mut seal_keys = Vec::with_capacity(2);
        if let Some(post_quantum_half) = &exit.exit_mlkem768_pubkey {
            if post_quantum_half.len() != FROZEN_POST_QUANTUM_HALF_LEN {
                return Err(ChainV3Error::InconsistentSealKeys);
            }
            let mut hybrid = post_quantum_half.clone();
            hybrid.extend_from_slice(&classical);
            seal_keys.push(TypedKey {
                id: KemSuite::FROZEN_HYBRID.id(),
                public_key: hybrid,
            });
        }
        seal_keys.push(TypedKey {
            id: KemSuite::FROZEN_CLASSICAL.id(),
            public_key: classical,
        });
        Ok(Self {
            node_id: relay.relay_id,
            identity_keys: vec![TypedKey {
                id: SigAlg::FROZEN_FORMATS.id(),
                public_key: relay.relay_ed25519_pubkey.to_vec(),
            }],
            seal_keys,
            dns_disabled: exit.dns_disabled,
            asn,
            country: country.to_owned(),
        })
    }

    /// The relay descriptor payload.
    #[must_use]
    pub fn relay_payload(&self) -> Vec<u8> {
        with_context(
            WARREN_PKI_OPERATIONAL_RELAY_V3,
            &WireRelay {
                node_id: self.node_id,
                identity_keys: &self.identity_keys,
            },
        )
    }

    /// The exit descriptor payload.
    #[must_use]
    pub fn exit_payload(&self) -> Vec<u8> {
        with_context(
            WARREN_PKI_OPERATIONAL_EXIT_V3,
            &WireExit {
                node_id: self.node_id,
                identity_keys: &self.identity_keys,
                dns_disabled: self.dns_disabled,
                seal_keys: &self.seal_keys,
            },
        )
    }

    /// The attestation payload.
    #[must_use]
    pub fn attestation_payload(&self) -> Vec<u8> {
        with_context(
            WARREN_PKI_OPERATIONAL_NODE_V3,
            &WireAttestation {
                node_id: self.node_id,
                identity_keys: &self.identity_keys,
                asn: self.asn,
                country: &self.country,
            },
        )
    }

    /// The node's digest in the signed list.
    #[must_use]
    pub fn digest(&self) -> NodeDigest {
        let wire = WireNode {
            relay: &self.relay_payload(),
            exit: &self.exit_payload(),
            attestation: &self.attestation_payload(),
        };
        kdf::digest(&[&postcard::to_stdvec(&wire).unwrap_or_default()])
    }

    /// The identity key the `/v1` and `/v2` handshakes pin.
    ///
    /// # Errors
    ///
    /// [`ChainV3Error::NoLegacyIdentity`] when the set holds no Ed25519 key
    /// of the right length.
    pub fn legacy_identity(&self) -> Result<FrozenIdentityKey, ChainV3Error> {
        self.identity_keys
            .iter()
            .find(|key| key.id == SigAlg::FROZEN_FORMATS.id())
            .and_then(|key| key.public_key.as_slice().try_into().ok())
            .ok_or(ChainV3Error::NoLegacyIdentity)
    }

    /// The suites the exit offers, strongest first: each seal key of a
    /// registered suite whose length is the registry's. A seal key of an
    /// unknown suite offers nothing; one of a known suite and the wrong
    /// length makes the node offer nothing at all, as a malformed key does
    /// in the `/v2` descriptor.
    #[must_use]
    pub fn seal_offer(&self) -> Vec<KemSuite> {
        let mut offer = Vec::with_capacity(self.seal_keys.len());
        for key in &self.seal_keys {
            let Ok(suite) = KemSuite::try_from(key.id) else {
                continue;
            };
            if key.public_key.len() != suite.public_key_len() {
                return Vec::new();
            }
            offer.push(suite);
        }
        offer.sort_unstable_by(|a, b| b.cmp(a));
        offer.dedup();
        offer
    }

    /// The seal key of `suite`, if the exit offers it.
    #[must_use]
    pub fn seal_key(&self, suite: KemSuite) -> Option<&[u8]> {
        if !self.seal_offer().contains(&suite) {
            return None;
        }
        self.seal_keys
            .iter()
            .find(|key| key.id == suite.id())
            .map(|key| key.public_key.as_slice())
    }

    /// The classical seal key and the optional post-quantum half the `/v2`
    /// exit descriptor carries for these seal keys.
    ///
    /// # Errors
    ///
    /// [`ChainV3Error::InconsistentSealKeys`] when the node offers no
    /// classical key, or the classical half of its hybrid key is another key.
    pub fn v2_seal_keys(&self) -> Result<(FrozenClassicalSealKey, Option<Vec<u8>>), ChainV3Error> {
        let classical: FrozenClassicalSealKey = self
            .seal_key(KemSuite::FROZEN_CLASSICAL)
            .and_then(|key| key.try_into().ok())
            .ok_or(ChainV3Error::InconsistentSealKeys)?;
        let post_quantum_half = match self.seal_key(KemSuite::FROZEN_HYBRID) {
            None => None,
            Some(hybrid) => {
                let (post_quantum_half, tail) = hybrid.split_at(FROZEN_POST_QUANTUM_HALF_LEN);
                if tail != classical {
                    return Err(ChainV3Error::InconsistentSealKeys);
                }
                Some(post_quantum_half.to_vec())
            }
        };
        Ok((classical, post_quantum_half))
    }
}

/// The operational key set a root certified.
#[derive(Debug, Clone)]
pub struct OperationalKeySet {
    keys: Vec<AnchorKey>,
    legacy: Option<FrozenVerifyingKey>,
}

impl OperationalKeySet {
    /// The certified keys of a registered suite other than the legacy one.
    #[must_use]
    pub fn keys(&self) -> &[AnchorKey] {
        &self.keys
    }

    /// The certified Ed25519 key of the `/v1` and `/v2` descriptors.
    #[must_use]
    pub const fn legacy_key(&self) -> Option<&FrozenVerifyingKey> {
        self.legacy.as_ref()
    }

    /// Verify the operational signatures over the node list: `served` are
    /// the nodes the directory carries, `omitted` the digests of the nodes
    /// the server left out.
    ///
    /// # Errors
    ///
    /// [`ChainV3Error::DuplicateNode`] when a digest appears twice,
    /// [`ChainV3Error::NodeList`] when the signatures leave the policy
    /// uncovered, which a node changed after signing causes.
    pub fn verify_node_list(
        &self,
        row: &PolicyRow,
        served: &[NodeDescriptorV3],
        omitted: &[NodeDigest],
        signatures: &SignatureSet,
    ) -> Result<(), ChainV3Error> {
        let mut digests: Vec<NodeDigest> = served.iter().map(NodeDescriptorV3::digest).collect();
        digests.extend_from_slice(omitted);
        let count = digests.len();
        digests.sort_unstable();
        digests.dedup();
        if digests.len() != count {
            return Err(ChainV3Error::DuplicateNode);
        }
        evaluate(
            &self.keys,
            row,
            &node_list_v3_payload(&digests),
            signatures,
            Verification::Object,
        )
        .map_err(ChainV3Error::NodeList)
    }
}

/// Verify the root's certification of an operational key set.
///
/// # Errors
///
/// [`ChainV3Error::OperationalCertificate`] when the root's signatures leave
/// `row` uncovered, [`ChainV3Error::MalformedOperationalKey`] when a
/// certified key of a registered suite fails its decoder.
pub fn verify_operational_cert_v3(
    root: &TrustAnchor,
    row: &PolicyRow,
    keys: &[TypedKey],
    certificate: &SignatureSet,
) -> Result<OperationalKeySet, ChainV3Error> {
    root.verify_object(row, &operational_cert_v3_payload(keys), certificate)
        .map_err(ChainV3Error::OperationalCertificate)?;
    let mut set = OperationalKeySet {
        keys: Vec::with_capacity(keys.len()),
        legacy: None,
    };
    for key in keys {
        match SigAlg::try_from(key.id) {
            Ok(SigAlg::FROZEN_FORMATS) => {
                let bytes: FrozenIdentityKey = key
                    .public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| ChainV3Error::MalformedOperationalKey)?;
                set.legacy = Some(
                    frozen_verifying_key(&bytes).ok_or(ChainV3Error::MalformedOperationalKey)?,
                );
            }
            Ok(alg) => set.keys.push(AnchorKey {
                key: PublicKey::decode(alg, &key.public_key)
                    .map_err(|_| ChainV3Error::MalformedOperationalKey)?,
                purpose: KeyPurpose::Objects,
            }),
            Err(_) => {}
        }
    }
    Ok(set)
}

/// Sign `payload` with each signer and its hedging bytes.
///
/// # Errors
///
/// [`ChainV3Error::Signing`] if a backend refuses.
pub fn sign_v3_payload(
    payload: &[u8],
    signers: &[(&SigningKey, Hedge)],
) -> Result<SignatureSet, ChainV3Error> {
    let mut set = SignatureSet::default();
    for (key, rnd) in signers {
        set.sign(key, payload, rnd).map_err(ChainV3Error::Signing)?;
    }
    Ok(set)
}

/// The typed key a [`SigningKey`] publishes.
#[must_use]
pub fn typed_public_key(key: &SigningKey) -> TypedKey {
    TypedKey {
        id: key.alg().id(),
        public_key: key.public_key().as_bytes().to_vec(),
    }
}
