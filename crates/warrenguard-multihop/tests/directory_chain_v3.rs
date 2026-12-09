//! The `/v3` directory chain: the root certifies the operational key set,
//! the operational key set signs the node list.
// The frozen operational key is built with the primitive itself, an oracle
// the suite's wrapper cannot move.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use ed25519_dalek::{Signer, SigningKey as Ed25519SigningKey};
use warrenguard_multihop::directory_chain_v3::{
    ChainV3Error, NodeDescriptorV3, OperationalKeySet, TypedKey, node_list_v3_payload,
    operational_cert_v3_payload, sign_v3_payload, typed_public_key, verify_operational_cert_v3,
};
use warrenguard_multihop::{
    ExitDescriptorSigned, ExitId, KemSuite, MLKEM768_ENCAPS_KEY_LEN, RelayDescriptorSigned,
    exit_descriptor_signing_payload_pq, relay_descriptor_signing_payload,
};
use warrenguard_suite::signature::{
    AnchorKey, HolderSeed, KeyClass, KeyPurpose, SetRefusal, SignatureSet, SigningKey, TrustAnchor,
    UncoveredReason,
};
use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

fn key(class: &'static str, label: u8, alg: SigAlg) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([label; 32]),
        KeyClass::new(class).expect("a class"),
        alg,
        KeyPurpose::Objects,
    )
    .expect("a key")
}

fn object_row() -> PolicyRow {
    PolicyRow::new(
        SigPolicy::Hybrid,
        vec![SigAlg::ANCHOR],
        vec![SigAlg::ANCHOR],
        Vec::new(),
    )
    .expect("a row")
}

struct Fleet {
    root: SigningKey,
    operational: SigningKey,
    legacy_operational: Ed25519SigningKey,
    nodes: Vec<(RelayDescriptorSigned, ExitDescriptorSigned)>,
}

fn v2_node(
    operational: &Ed25519SigningKey,
    label: u8,
) -> (RelayDescriptorSigned, ExitDescriptorSigned) {
    let identity = Ed25519SigningKey::from_bytes(&[label; 32])
        .verifying_key()
        .to_bytes();
    let node_id = [label; 16];
    let x25519 = [label.wrapping_add(1); 32];
    let mlkem = vec![label; MLKEM768_ENCAPS_KEY_LEN];
    let relay_signature = operational
        .sign(&relay_descriptor_signing_payload(&node_id, &identity))
        .to_bytes();
    let exit_signature = operational
        .sign(&exit_descriptor_signing_payload_pq(
            ExitId::from_bytes(node_id),
            &x25519,
            false,
            &mlkem,
        ))
        .to_bytes();
    (
        RelayDescriptorSigned {
            relay_id: node_id,
            relay_ed25519_pubkey: identity,
            endpoint: "192.0.2.1:7000".parse().expect("an address"),
            endpoint_v6: None,
            cover_domain: None,
            tcp_fallback: false,
            signature: relay_signature,
        },
        ExitDescriptorSigned {
            exit_id: ExitId::from_bytes(node_id),
            exit_ed25519_pubkey: identity,
            exit_x25519_multihop_pubkey: x25519,
            endpoint: None,
            cover_domain: None,
            signature: exit_signature,
            dns_disabled: false,
            exit_mlkem768_pubkey: Some(mlkem),
        },
    )
}

fn fleet(count: u8) -> Fleet {
    let legacy_operational = Ed25519SigningKey::from_bytes(&[0xee; 32]);
    let nodes = (1..=count)
        .map(|label| v2_node(&legacy_operational, label))
        .collect();
    Fleet {
        root: key("root", 1, SigAlg::ANCHOR),
        operational: key("operational", 2, SigAlg::ANCHOR),
        legacy_operational,
        nodes,
    }
}

impl Fleet {
    fn root_anchor(&self) -> TrustAnchor {
        TrustAnchor::new(
            b"warren/test/root".to_vec(),
            1,
            vec![AnchorKey {
                key: self.root.public_key().clone(),
                purpose: KeyPurpose::Objects,
            }],
        )
    }

    fn operational_keys(&self) -> Vec<TypedKey> {
        vec![
            typed_public_key(&self.operational),
            TypedKey {
                id: SigAlg::Ed25519Legacy.id(),
                public_key: self.legacy_operational.verifying_key().to_bytes().to_vec(),
            },
        ]
    }

    fn certificate(&self) -> SignatureSet {
        sign_v3_payload(
            &operational_cert_v3_payload(&self.operational_keys()),
            &[(&self.root, [1; 32])],
        )
        .expect("signed")
    }

    fn descriptors(&self) -> Vec<NodeDescriptorV3> {
        self.nodes
            .iter()
            .map(|(relay, exit)| {
                NodeDescriptorV3::from_v2(relay, exit, 64_500, "nl").expect("one node")
            })
            .collect()
    }

    fn node_list_signatures(&self) -> SignatureSet {
        let digests: Vec<_> = self
            .descriptors()
            .iter()
            .map(NodeDescriptorV3::digest)
            .collect();
        sign_v3_payload(
            &node_list_v3_payload(&digests),
            &[(&self.operational, [2; 32])],
        )
        .expect("signed")
    }

    fn operational_set(&self) -> OperationalKeySet {
        verify_operational_cert_v3(
            &self.root_anchor(),
            &object_row(),
            &self.operational_keys(),
            &self.certificate(),
        )
        .expect("the root certifies the operational set")
    }
}

#[test]
fn a_chain_signed_by_the_root_and_the_operational_set_verifies() {
    let fleet = fleet(3);
    let operational = fleet.operational_set();
    assert_eq!(
        operational.legacy_key(),
        Some(&fleet.legacy_operational.verifying_key()),
        "the certified legacy key is the one the v2 descriptors verify against"
    );
    operational
        .verify_node_list(
            &object_row(),
            &fleet.descriptors(),
            &[],
            &fleet.node_list_signatures(),
        )
        .expect("every node is in the signed list");
}

#[test]
fn a_certificate_signed_by_the_legacy_root_alone_is_refused() {
    let fleet = fleet(1);
    let legacy_root = key("root", 9, SigAlg::ANCHOR);
    let mut certificate = SignatureSet::default();
    certificate
        .sign(
            &legacy_root,
            &operational_cert_v3_payload(&fleet.operational_keys()),
            &[0; 32],
        )
        .expect("signed");
    let refusal = verify_operational_cert_v3(
        &fleet.root_anchor(),
        &object_row(),
        &fleet.operational_keys(),
        &certificate,
    )
    .expect_err("a key outside the root anchor certifies nothing");
    assert!(matches!(
        refusal,
        ChainV3Error::OperationalCertificate(SetRefusal {
            reason: UncoveredReason::NoSignature,
            ..
        })
    ));
}

#[test]
fn a_certificate_over_another_key_set_is_refused() {
    let fleet = fleet(1);
    let mut keys = fleet.operational_keys();
    keys.push(typed_public_key(&key("operational", 7, SigAlg::ANCHOR)));
    assert!(matches!(
        verify_operational_cert_v3(
            &fleet.root_anchor(),
            &object_row(),
            &keys,
            &fleet.certificate()
        ),
        Err(ChainV3Error::OperationalCertificate(_))
    ));
}

#[test]
fn an_exit_kem_key_changed_under_a_valid_classical_signature_alone_is_refused() {
    // Whoever holds the classical operational key re-signs the exit's /v2
    // descriptor with an ML-KEM key of their own: the /v2 signature verifies,
    // and the node no longer matches the list the composite key signed.
    let fleet = fleet(2);
    let mut descriptors = fleet.descriptors();
    let (relay, exit) = &fleet.nodes[0];
    let mut forged = exit.clone();
    let substituted = vec![0x42; MLKEM768_ENCAPS_KEY_LEN];
    forged.signature = fleet
        .legacy_operational
        .sign(&exit_descriptor_signing_payload_pq(
            forged.exit_id,
            &forged.exit_x25519_multihop_pubkey,
            false,
            &substituted,
        ))
        .to_bytes();
    forged.exit_mlkem768_pubkey = Some(substituted);
    warrenguard_multihop::verify_exit_descriptor_pq(
        &fleet.legacy_operational.verifying_key(),
        &forged,
    )
    .expect("the classical signature alone is valid");
    descriptors[0] = NodeDescriptorV3::from_v2(relay, &forged, 64_500, "nl").expect("one node");
    let refusal = fleet
        .operational_set()
        .verify_node_list(
            &object_row(),
            &descriptors,
            &[],
            &fleet.node_list_signatures(),
        )
        .expect_err("the substituted key is outside the composite-signed list");
    assert!(matches!(refusal, ChainV3Error::NodeList(_)));
}

#[test]
fn a_server_may_reorder_its_nodes_and_leave_some_out() {
    let fleet = fleet(3);
    let mut descriptors = fleet.descriptors();
    let left_out = descriptors.remove(1).digest();
    descriptors.reverse();
    fleet
        .operational_set()
        .verify_node_list(
            &object_row(),
            &descriptors,
            &[left_out],
            &fleet.node_list_signatures(),
        )
        .expect("order and omission do not touch the signed digests");
    let refusal = fleet.operational_set().verify_node_list(
        &object_row(),
        &descriptors,
        &[],
        &fleet.node_list_signatures(),
    );
    assert!(
        matches!(refusal, Err(ChainV3Error::NodeList(_))),
        "a node left out without its digest changes the list"
    );
}

#[test]
fn a_node_served_twice_is_refused() {
    let fleet = fleet(2);
    let mut descriptors = fleet.descriptors();
    let first = descriptors[0].clone();
    descriptors.push(first);
    assert_eq!(
        fleet.operational_set().verify_node_list(
            &object_row(),
            &descriptors,
            &[],
            &fleet.node_list_signatures()
        ),
        Err(ChainV3Error::DuplicateNode)
    );
}

#[test]
fn a_node_list_signed_by_a_key_outside_the_certified_set_is_refused() {
    let fleet = fleet(1);
    let digests: Vec<_> = fleet
        .descriptors()
        .iter()
        .map(NodeDescriptorV3::digest)
        .collect();
    let stranger = key("operational", 8, SigAlg::ANCHOR);
    let signatures =
        sign_v3_payload(&node_list_v3_payload(&digests), &[(&stranger, [3; 32])]).expect("signed");
    assert!(matches!(
        fleet.operational_set().verify_node_list(
            &object_row(),
            &fleet.descriptors(),
            &[],
            &signatures
        ),
        Err(ChainV3Error::NodeList(SetRefusal {
            reason: UncoveredReason::NoSignature,
            ..
        }))
    ));
}

#[test]
fn the_seal_offer_is_read_from_the_signed_suite_list() {
    let fleet = fleet(1);
    let node = &fleet.descriptors()[0];
    assert_eq!(node.seal_offer(), vec![KemSuite::XWing768, KemSuite::Dhkem]);
    let (x25519, mlkem) = node.v2_seal_keys().expect("consistent keys");
    assert_eq!(x25519, fleet.nodes[0].1.exit_x25519_multihop_pubkey);
    assert_eq!(mlkem, fleet.nodes[0].1.exit_mlkem768_pubkey);

    let mut unknown = node.clone();
    unknown.seal_keys.push(TypedKey {
        id: 0x0777,
        public_key: vec![1; 9],
    });
    assert_eq!(
        unknown.seal_offer(),
        vec![KemSuite::XWing768, KemSuite::Dhkem],
        "a suite this build does not know offers nothing and blocks nothing"
    );

    let mut truncated = node.clone();
    truncated.seal_keys[0].public_key.pop();
    assert!(
        truncated.seal_offer().is_empty(),
        "a key of a known suite and the wrong length offers no suite at all"
    );

    let mut mismatched = node.clone();
    let last = mismatched.seal_keys[0].public_key.len() - 1;
    mismatched.seal_keys[0].public_key[last] ^= 1;
    assert_eq!(
        mismatched.v2_seal_keys(),
        Err(ChainV3Error::InconsistentSealKeys)
    );
}

#[test]
fn a_relay_and_an_exit_of_two_nodes_are_not_one_v3_node() {
    let fleet = fleet(2);
    assert_eq!(
        NodeDescriptorV3::from_v2(&fleet.nodes[0].0, &fleet.nodes[1].1, 0, "nl"),
        Err(ChainV3Error::NodeMismatch)
    );
}

#[test]
fn each_payload_starts_with_its_own_context() {
    let node = &fleet(1).descriptors()[0];
    let payloads = [
        node.relay_payload(),
        node.exit_payload(),
        node.attestation_payload(),
    ];
    for (payload, context) in payloads.iter().zip([
        warrenguard_multihop::directory_chain_v3::WARREN_PKI_OPERATIONAL_RELAY_V3,
        warrenguard_multihop::directory_chain_v3::WARREN_PKI_OPERATIONAL_EXIT_V3,
        warrenguard_multihop::directory_chain_v3::WARREN_PKI_OPERATIONAL_NODE_V3,
    ]) {
        assert!(payload.starts_with(context));
    }
    let mut attested_elsewhere = node.clone();
    attested_elsewhere.country = "de".into();
    assert_ne!(
        attested_elsewhere.digest(),
        node.digest(),
        "the country is covered"
    );
}
