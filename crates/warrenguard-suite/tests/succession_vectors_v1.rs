//! Replays `vectors/succession_v1.json`: a three-generation chain, each
//! refusal of a succession statement, and objects verified after one.

mod common;

use common::{anchor_keys, bytes, load, row, text};
use serde_json::Value;
use warrenguard_suite::signature::{
    AnchorKey, HolderSeed, KeyClass, KeyPurpose, SignatureSet, SignedSuccession, SigningKey,
    SuccessionError, SuccessionStatement, TrustAnchor,
};
use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

fn anchor(value: &Value) -> TrustAnchor {
    TrustAnchor::new(
        bytes(&value["subject_hex"]),
        value["generation"].as_u64().expect("a generation"),
        anchor_keys(&value["keys"]),
    )
}

#[test]
fn every_chain_replays_to_its_verdict() {
    let file = load("succession_v1.json");
    assert_eq!(text(&file["schema"]), "succession/v1");
    let statements = file["signed_statements"].as_object().expect("statements");
    let cases = file["cases"].as_array().expect("cases");
    assert!(cases.len() >= 16);
    for case in cases {
        let name = text(&case["name"]);
        let mut held = anchor(&case["start"]);
        let chain: Vec<Vec<u8>> = case["chain"]
            .as_array()
            .expect("a chain")
            .iter()
            .map(|link| bytes(&statements[text(link)]))
            .collect();
        let got = held.replay(&row(&case["row"]), chain.iter().map(Vec::as_slice));
        match text(&case["verdict"]) {
            "valid" => assert_eq!(got, Ok(()), "{name}"),
            "refused" => assert_eq!(
                got.map_err(|e| e.to_string()),
                Err(text(&case["refusal"]).to_owned()),
                "{name}"
            ),
            other => panic!("unknown verdict {other}"),
        }
        assert_eq!(
            held.generation(),
            case["reached_generation"].as_u64().expect("a generation"),
            "{name}"
        );
        assert_eq!(
            held,
            anchor(&case["reached"]),
            "{name} keeps the anchor it reached"
        );
    }
}

#[test]
fn every_signed_statement_round_trips_or_is_malformed() {
    let file = load("succession_v1.json");
    for (name, signed) in file["signed_statements"].as_object().expect("statements") {
        let encoded = bytes(signed);
        match SignedSuccession::decode(&encoded) {
            Ok(decoded) => {
                assert_eq!(decoded.encode(), encoded, "{name}");
                match (
                    name.as_str(),
                    SuccessionStatement::decode(decoded.statement_bytes()),
                ) {
                    ("bad_key", got) => assert_eq!(got, Err(SuccessionError::Malformed)),
                    // A key of an unknown suite is dropped on decoding.
                    ("unknown_suite_only", got) => {
                        assert_eq!(got.map(|statement| statement.keys.len()), Ok(0));
                    }
                    (_, got) => assert_eq!(
                        got.map(|statement| statement.encode()).as_deref(),
                        Ok(decoded.statement_bytes()),
                        "{name}"
                    ),
                }
            }
            Err(e) => {
                assert_eq!(e, SuccessionError::Malformed);
                assert_eq!(name, "st1_truncated");
            }
        }
    }
}

#[test]
fn an_object_signed_by_a_replaced_generation_is_refused() {
    let file = load("succession_v1.json");
    for case in file["objects"].as_array().expect("objects") {
        let name = text(&case["name"]);
        let held = anchor(&case["anchor"]);
        let set = SignatureSet::decode(&bytes(&case["set_hex"])).expect(name);
        let got = held.verify_object(&row(&case["row"]), &bytes(&case["body_hex"]), &set);
        match text(&case["verdict"]) {
            "valid" => assert_eq!(got, Ok(()), "{name}"),
            "refused" => {
                let refusal = got.expect_err(name);
                assert_eq!(
                    refusal.requirement.text(),
                    text(&case["requirement"]),
                    "{name}"
                );
                assert_eq!(refusal.reason.to_string(), text(&case["reason"]), "{name}");
            }
            other => panic!("unknown verdict {other}"),
        }
    }
}

fn holder(label: u8, alg: SigAlg, purpose: KeyPurpose) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([label; 32]),
        KeyClass::new("root").expect("a class"),
        alg,
        purpose,
    )
    .expect("a derivable suite")
}

fn keys(signers: &[&SigningKey]) -> Vec<AnchorKey> {
    signers
        .iter()
        .map(|key| AnchorKey {
            key: key.public_key().clone(),
            purpose: key.purpose(),
        })
        .collect()
}

#[test]
fn a_chain_this_crate_signs_replays_and_moves_the_anchor() {
    let row = PolicyRow::new(
        SigPolicy::HybridWithHashAnchor,
        vec![SigAlg::ANCHOR, SigAlg::OPERATOR_HASH_ANCHOR],
        vec![SigAlg::ANCHOR, SigAlg::OPERATOR_HASH_ANCHOR],
        Vec::new(),
    )
    .expect("a row");
    let composite0 = holder(1, SigAlg::ANCHOR, KeyPurpose::Objects);
    let hash_anchor = holder(2, SigAlg::OPERATOR_HASH_ANCHOR, KeyPurpose::SuccessionOnly);
    let composite1 = holder(3, SigAlg::ANCHOR, KeyPurpose::Objects);
    let subject = b"warren/test-anchor".to_vec();
    let mut held = TrustAnchor::new(subject.clone(), 0, keys(&[&composite0, &hash_anchor]));
    let statement = SuccessionStatement {
        subject,
        generation: 1,
        keys: keys(&[&composite1, &hash_anchor]),
    };
    let signed = SignedSuccession::sign(
        &statement,
        &[(&composite0, [7; 32]), (&hash_anchor, [8; 32])],
    )
    .expect("signed")
    .encode();
    let before = held.clone();
    assert_eq!(held.apply(&row, &signed), Ok(()));
    assert_eq!(held.generation(), 1);
    assert_eq!(held.keys(), statement.keys.as_slice());
    assert_eq!(
        held.apply(&row, &signed),
        Err(SuccessionError::StaleGeneration)
    );
    let mut stale = before;
    let unsigned = SignedSuccession::sign(&statement, &[(&composite0, [7; 32])])
        .expect("signed")
        .encode();
    assert_eq!(
        stale.apply(&row, &unsigned).map_err(|e| e.to_string()),
        Err("uncovered:family:hash_functions:no_signature".to_owned())
    );
    assert_eq!(stale.generation(), 0);
}
