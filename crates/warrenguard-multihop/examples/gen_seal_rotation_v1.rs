//! Generates `vectors/seal_rotation_v1.json`: the statement an exit signs with
//! its node key to certify the seal keys it draws at random (docs/92).
//!
//! `cargo run -p warrenguard-multihop --features signatures --example
//! gen_seal_rotation_v1 -- vectors/seal_rotation_v1.json` (or to stdout with
//! no path).
//!
//! The seal keys are synthetic bytes of the registry lengths: the statement
//! carries them, the client checks their length, and a seal to them is
//! pinned by the seal vectors. Every refused statement is built field by
//! field and signed here, so the reader is judged on content.
// The refused signatures come from the primitive itself, an oracle the
// suite's wrapper cannot move.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

#[cfg(not(feature = "signatures"))]
fn main() {
    eprintln!("re-run with --features signatures");
}

#[cfg(feature = "signatures")]
fn main() {
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};
    use warrenguard_multihop::directory_chain_v3::TypedKey;
    use warrenguard_multihop::seal_rotation::{
        SEAL_ROTATION_CLOCK_SKEW_SECS, SEAL_ROTATION_MAX_WINDOW_SECS, SEAL_ROTATION_PERIOD_SECS,
        SealRotationStatement, SignedSealRotation, WARREN_PKI_NODE_SEAL_ROTATION_V1,
    };
    use warrenguard_multihop::{KemSuite, SigAlg};

    const NOW: u64 = 1_800_000_000;
    let node_seed = [0x5a; 32];
    let node_key = SigningKey::from_bytes(&node_seed);
    let identity = node_key.verifying_key().to_bytes().to_vec();
    let node_id = [0x3c; 16];
    let directory_seal = vec![0xd1; KemSuite::FROZEN_CLASSICAL.public_key_len()];
    let hybrid = TypedKey {
        id: KemSuite::FROZEN_HYBRID.id(),
        public_key: (0..KemSuite::FROZEN_HYBRID.public_key_len())
            .map(|i| u8::try_from(i % 251).expect("below 251"))
            .collect(),
    };
    let classical = TypedKey {
        id: KemSuite::FROZEN_CLASSICAL.id(),
        public_key: vec![0xa1; KemSuite::FROZEN_CLASSICAL.public_key_len()],
    };

    let keys_json = |keys: &[TypedKey]| -> Value {
        keys.iter()
            .map(|k| json!({ "kem_suite": k.id, "public_key_hex": hex::encode(&k.public_key) }))
            .collect()
    };
    let statement =
        |seal_keys: Vec<TypedKey>, not_before: u64, not_after: u64| SealRotationStatement {
            node_id,
            seal_keys,
            not_before,
            not_after,
        };
    let sign_with = |stmt: SealRotationStatement, key: &SigningKey| {
        let signature = key.sign(&stmt.signing_payload()).to_bytes();
        SignedSealRotation {
            statement: stmt,
            signature,
        }
    };

    let valid = |name: &str, signed: SignedSealRotation, now: u64| {
        let s = &signed.statement;
        json!({
            "name": name,
            "now": now,
            "statement": {
                "node_id_hex": hex::encode(s.node_id),
                "seal_keys": keys_json(&s.seal_keys),
                "not_before": s.not_before,
                "not_after": s.not_after,
            },
            "signing_payload_hex": hex::encode(s.signing_payload()),
            "signature_hex": hex::encode(signed.signature),
            "transport_hex": hex::encode(signed.to_bytes()),
        })
    };
    let refused = |name: &str, transport: Vec<u8>, now: u64, reason: &str, note: &str| {
        json!({
            "name": name,
            "now": now,
            "transport_hex": hex::encode(transport),
            "reason": reason,
            "note": note,
        })
    };

    let both = vec![hybrid.clone(), classical.clone()];
    let day = SEAL_ROTATION_PERIOD_SECS;
    let good = sign_with(statement(both.clone(), NOW, NOW + 2 * day), &node_key);

    let mut tampered = good.clone();
    tampered.statement.seal_keys[1].public_key[0] ^= 1;
    let mut other_node = statement(both.clone(), NOW, NOW + day);
    other_node.node_id = [0x4d; 16];
    let mut short_key = both.clone();
    short_key[0].public_key.pop();
    let unknown_suite = vec![TypedKey {
        id: 0x7777,
        public_key: vec![1; 32],
    }];
    let good_bytes = good.to_bytes();
    let mut trailing = good_bytes.clone();
    trailing.push(0);

    let invalid = vec![
        refused(
            "signed_by_another_key",
            sign_with(
                statement(both.clone(), NOW, NOW + day),
                &SigningKey::from_bytes(&[0x22; 32]),
            )
            .to_bytes(),
            NOW,
            "bad_signature",
            "a party that relays the statement cannot choose the keys",
        ),
        refused(
            "key_changed_after_signing",
            tampered.to_bytes(),
            NOW,
            "bad_signature",
            "one bit of the classical key flipped",
        ),
        refused(
            "another_node",
            sign_with(other_node, &node_key).to_bytes(),
            NOW,
            "node_mismatch",
            "signed by this node key for another node id",
        ),
        refused(
            "window_wider_than_two_periods",
            sign_with(
                statement(both.clone(), NOW, NOW + SEAL_ROTATION_MAX_WINDOW_SECS + 1),
                &node_key,
            )
            .to_bytes(),
            NOW,
            "bad_window",
            "one second past the widest window",
        ),
        refused(
            "empty_window",
            sign_with(statement(both.clone(), NOW, NOW), &node_key).to_bytes(),
            NOW,
            "bad_window",
            "not_after equal to not_before",
        ),
        refused(
            "not_yet_valid",
            good_bytes.clone(),
            NOW - SEAL_ROTATION_CLOCK_SKEW_SECS - 1,
            "not_yet_valid",
            "one second before the skew allowance opens the window",
        ),
        refused(
            "expired",
            good_bytes.clone(),
            NOW + 2 * day + SEAL_ROTATION_CLOCK_SKEW_SECS,
            "expired",
            "the first second past the skew allowance",
        ),
        refused(
            "seal_key_of_another_length",
            sign_with(statement(short_key, NOW, NOW + day), &node_key).to_bytes(),
            NOW,
            "inconsistent_seal_keys",
            "a hybrid key one byte short",
        ),
        refused(
            "no_known_suite",
            sign_with(statement(unknown_suite, NOW, NOW + day), &node_key).to_bytes(),
            NOW,
            "inconsistent_seal_keys",
            "a suite number the registry does not hold, and nothing else",
        ),
        refused(
            "trailing_byte",
            trailing,
            NOW,
            "malformed",
            "one byte after the signature",
        ),
        refused(
            "truncated",
            good_bytes[..good_bytes.len() - 1].to_vec(),
            NOW,
            "malformed",
            "the last byte of the signature lost",
        ),
    ];

    let doc = json!({
        "schema": "seal_rotation/v1",
        "description": "A node certifies the seal keys it draws at random with its node key (warrenguard docs/92). The client verifies the transport bytes against the identity key the signed directory names for the node, checks node_id, the window at `now` with the skew allowance, and the key lengths, then seals to the statement's keys. Seal keys are synthetic bytes of the registry lengths.",
        "context": String::from_utf8(WARREN_PKI_NODE_SEAL_ROTATION_V1.to_vec()).expect("ascii"),
        "period_secs": SEAL_ROTATION_PERIOD_SECS,
        "max_window_secs": SEAL_ROTATION_MAX_WINDOW_SECS,
        "clock_skew_secs": SEAL_ROTATION_CLOCK_SKEW_SECS,
        "node_seed_hex": hex::encode(node_seed),
        "node": {
            "node_id_hex": hex::encode(node_id),
            "identity_keys": [
                { "sig_alg": SigAlg::FROZEN_FORMATS.id(), "public_key_hex": hex::encode(&identity) }
            ],
            "seal_keys": [
                { "kem_suite": KemSuite::FROZEN_CLASSICAL.id(), "public_key_hex": hex::encode(&directory_seal) }
            ],
        },
        "valid": [
            valid("hybrid_then_classical", good.clone(), NOW),
            valid(
                "classical_only_at_the_skew_edge",
                sign_with(statement(vec![classical.clone()], NOW, NOW + day), &node_key),
                NOW + day + SEAL_ROTATION_CLOCK_SKEW_SECS - 1,
            ),
            valid(
                "hybrid_only_before_its_start_inside_the_skew",
                sign_with(statement(vec![hybrid], NOW, NOW + day), &node_key),
                NOW - SEAL_ROTATION_CLOCK_SKEW_SECS,
            ),
        ],
        "invalid": invalid,
    });
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&doc).expect("serializes")
    );
    match std::env::args().nth(1) {
        Some(path) => std::fs::write(&path, text).expect("write the vector file"),
        None => print!("{text}"),
    }
}
