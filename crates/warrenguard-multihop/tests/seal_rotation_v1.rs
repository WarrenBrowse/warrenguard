//! Replays `vectors/seal_rotation_v1.json` (the shared `warren-vectors`
//! submodule): the engine reads every valid statement to the seal keys it
//! certifies, re-signs it to the same bytes from the node seed, and refuses
//! every invalid one with the reason code the file names.
#![cfg(feature = "signatures")]

use serde::Deserialize;
use warrenguard_multihop::directory_chain_v3::{NodeDescriptorV3, TypedKey};
use warrenguard_multihop::seal_rotation::{
    SEAL_ROTATION_CLOCK_SKEW_SECS, SEAL_ROTATION_MAX_WINDOW_SECS, SEAL_ROTATION_PERIOD_SECS,
    SealRotationStatement, SignedSealRotation, WARREN_PKI_NODE_SEAL_ROTATION_V1,
};
use warrenguard_suite::frozen::frozen_signing_key;

#[derive(Deserialize)]
struct File {
    schema: String,
    context: String,
    period_secs: u64,
    max_window_secs: u64,
    clock_skew_secs: u64,
    node_seed_hex: String,
    node: Node,
    valid: Vec<Valid>,
    invalid: Vec<Invalid>,
}

#[derive(Deserialize)]
struct Node {
    node_id_hex: String,
    identity_keys: Vec<Key>,
    seal_keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    #[serde(alias = "sig_alg", alias = "kem_suite")]
    id: u16,
    public_key_hex: String,
}

#[derive(Deserialize)]
struct Statement {
    node_id_hex: String,
    seal_keys: Vec<Key>,
    not_before: u64,
    not_after: u64,
}

#[derive(Deserialize)]
struct Valid {
    name: String,
    now: u64,
    statement: Statement,
    signing_payload_hex: String,
    signature_hex: String,
    transport_hex: String,
}

#[derive(Deserialize)]
struct Invalid {
    name: String,
    now: u64,
    transport_hex: String,
    reason: String,
}

fn load() -> File {
    let path = format!(
        "{}/../../vectors/seal_rotation_v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("read vectors/seal_rotation_v1.json: {e}; run `git submodule update --init`")
    });
    serde_json::from_str(&text).expect("the vector file parses")
}

fn bytes(hex_text: &str) -> Vec<u8> {
    hex::decode(hex_text).expect("hex")
}

fn keys(keys: &[Key]) -> Vec<TypedKey> {
    keys.iter()
        .map(|k| TypedKey {
            id: k.id,
            public_key: bytes(&k.public_key_hex),
        })
        .collect()
}

fn node_id(hex_text: &str) -> [u8; 16] {
    bytes(hex_text).try_into().expect("16 bytes")
}

fn node(file: &File) -> NodeDescriptorV3 {
    NodeDescriptorV3 {
        node_id: node_id(&file.node.node_id_hex),
        identity_keys: keys(&file.node.identity_keys),
        seal_keys: keys(&file.node.seal_keys),
        dns_disabled: false,
        asn: 0,
        country: "NL".to_owned(),
    }
}

#[test]
fn the_file_names_the_engine_constants() {
    let file = load();

    assert_eq!(file.schema, "seal_rotation/v1");
    assert_eq!(file.context.as_bytes(), WARREN_PKI_NODE_SEAL_ROTATION_V1);
    assert_eq!(file.period_secs, SEAL_ROTATION_PERIOD_SECS);
    assert_eq!(file.max_window_secs, SEAL_ROTATION_MAX_WINDOW_SECS);
    assert_eq!(file.clock_skew_secs, SEAL_ROTATION_CLOCK_SKEW_SECS);
}

#[test]
fn the_engine_signs_and_reads_every_valid_statement_of_the_vector() {
    let file = load();
    let node = node(&file);
    let node_key = frozen_signing_key(&bytes(&file.node_seed_hex).try_into().expect("32 bytes"));

    for case in &file.valid {
        let statement = SealRotationStatement {
            node_id: node_id(&case.statement.node_id_hex),
            seal_keys: keys(&case.statement.seal_keys),
            not_before: case.statement.not_before,
            not_after: case.statement.not_after,
        };
        assert_eq!(
            hex::encode(statement.signing_payload()),
            case.signing_payload_hex,
            "{}: the signed bytes moved",
            case.name
        );
        let signed = SignedSealRotation::sign(statement.clone(), &node_key);
        assert_eq!(
            hex::encode(signed.signature),
            case.signature_hex,
            "{}",
            case.name
        );
        assert_eq!(
            hex::encode(signed.to_bytes()),
            case.transport_hex,
            "{}",
            case.name
        );

        let read = SignedSealRotation::from_bytes(&bytes(&case.transport_hex))
            .unwrap_or_else(|e| panic!("{}: {e}", case.name));
        let rotated = read
            .apply_to(&node, case.now)
            .unwrap_or_else(|e| panic!("{}: refused with {}", case.name, e.code()));
        assert_eq!(rotated.seal_keys, statement.seal_keys, "{}", case.name);
    }
}

#[test]
fn the_engine_refuses_every_invalid_statement_with_its_reason() {
    let file = load();
    let node = node(&file);

    for case in &file.invalid {
        let verdict = SignedSealRotation::from_bytes(&bytes(&case.transport_hex))
            .and_then(|signed| signed.apply_to(&node, case.now));
        match verdict {
            Ok(_) => panic!("{}: accepted", case.name),
            Err(e) => assert_eq!(e.code(), case.reason, "{}", case.name),
        }
    }
}
