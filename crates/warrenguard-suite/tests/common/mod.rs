//! What the signature vector replays share: loading a file of the
//! `warren-vectors` submodule and reading its rows and anchors.

#![allow(dead_code)]

use serde_json::Value;
use warrenguard_suite::signature::{AnchorKey, KeyPurpose, PublicKey};
use warrenguard_suite::{PolicyRow, SigAlg};

pub(crate) fn load(name: &str) -> Value {
    let path = format!("{}/../../vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read vectors/{name}: {e}; run `git submodule update --init`"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

pub(crate) fn text(value: &Value) -> &str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("a string, got {value}"))
}

pub(crate) fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).unwrap_or_else(|e| panic!("hex: {e}"))
}

pub(crate) fn alg(value: &Value) -> SigAlg {
    SigAlg::from_text_id(text(value)).unwrap_or_else(|e| panic!("{value}: {e}"))
}

pub(crate) fn texts(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .expect("an array")
        .iter()
        .map(text)
        .collect()
}

/// A policy row of a vector file. Policy `curve25519_legacy` is built the
/// only way the crate allows, as a frozen format's row.
pub(crate) fn row(value: &Value) -> PolicyRow {
    let policy = text(&value["policy"]);
    if policy == "curve25519_legacy" {
        assert!(texts(&value["retired"]).is_empty());
        return PolicyRow::frozen_legacy(
            texts(&value["accepted"])
                .iter()
                .map(|t| alg(&Value::from(*t)))
                .collect(),
        );
    }
    PolicyRow::from_text_ids(
        policy,
        &texts(&value["offered"]),
        &texts(&value["accepted"]),
        &texts(&value["retired"]),
    )
    .unwrap_or_else(|e| panic!("row {value}: {e}"))
}

pub(crate) fn purpose(value: &Value) -> KeyPurpose {
    match text(value) {
        "objects" => KeyPurpose::Objects,
        "succession_only" => KeyPurpose::SuccessionOnly,
        other => panic!("unknown purpose {other}"),
    }
}

pub(crate) fn anchor_keys(value: &Value) -> Vec<AnchorKey> {
    value
        .as_array()
        .expect("an anchor")
        .iter()
        .map(|key| AnchorKey {
            key: PublicKey::decode(alg(&key["alg"]), &bytes(&key["public_key_hex"]))
                .expect("an anchor key decodes"),
            purpose: purpose(&key["purpose"]),
        })
        .collect()
}
