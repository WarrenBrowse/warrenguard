//! Replays the registry of `vectors/token_suite_v1.json` (the shared
//! `warren-vectors` submodule). The id of a token suite is the Privacy Pass
//! token type on the wire, so every implementation must agree on it and on
//! the lengths it implies; a failure means a registry entry moved.

use serde::Deserialize;
use warrenguard_suite::{Family, TokenSuite, TokenSuiteError};

#[derive(Deserialize)]
struct File {
    schema: String,
    families: Vec<FamilyEntry>,
    registry: Vec<Entry>,
    unknown_ids: Vec<u16>,
}

#[derive(Deserialize)]
struct FamilyEntry {
    text_id: String,
    class: String,
}

#[derive(Deserialize)]
struct Entry {
    id: u16,
    text_id: Option<String>,
    status: String,
    families: Option<Vec<String>>,
    modulus_bits: Option<usize>,
    authenticator_len: Option<usize>,
    token_len: Option<usize>,
    token_type_be_hex: String,
}

fn load() -> File {
    let path = format!(
        "{}/../../vectors/token_suite_v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("read vectors/token_suite_v1.json: {e}; run `git submodule update --init`")
    });
    serde_json::from_str(&raw).expect("parse token_suite_v1.json")
}

#[test]
fn every_registry_entry_matches_the_corpus() {
    let file = load();
    assert_eq!(file.schema, "token_suite/v1");
    let mut implemented = Vec::new();
    for entry in &file.registry {
        assert_eq!(
            hex::encode(entry.id.to_be_bytes()),
            entry.token_type_be_hex,
            "the id is the token type, big-endian"
        );
        match entry.status.as_str() {
            "implemented" => {
                let suite = TokenSuite::try_from(entry.id).expect("implemented id");
                assert_eq!(suite.id(), entry.id);
                assert_eq!(Some(suite.text_id()), entry.text_id.as_deref());
                assert_eq!(Some(suite.modulus_bits()), entry.modulus_bits);
                assert_eq!(Some(suite.authenticator_len()), entry.authenticator_len);
                assert_eq!(Some(suite.token_len()), entry.token_len);
                let families: Vec<&str> = suite.families().iter().map(|f| f.text_id()).collect();
                let expected: Vec<&str> = entry
                    .families
                    .as_deref()
                    .expect("an implemented suite names its families")
                    .iter()
                    .map(String::as_str)
                    .collect();
                assert_eq!(families, expected, "families of {}", entry.id);
                implemented.push(suite);
            }
            "reserved" => {
                assert_eq!(
                    TokenSuite::try_from(entry.id),
                    Err(TokenSuiteError::Reserved(entry.id))
                );
                assert!(TokenSuite::RESERVED_IDS.contains(&entry.id));
            }
            other => panic!("unknown registry status {other}"),
        }
    }
    assert_eq!(implemented, TokenSuite::ALL);
}

#[test]
fn every_family_of_the_corpus_has_its_class() {
    for entry in load().families {
        let family = Family::from_text_id(&entry.text_id).expect("a known family");
        assert_eq!(family.class().text_id(), entry.class);
    }
}

#[test]
fn every_unknown_id_of_the_corpus_is_refused() {
    for id in load().unknown_ids {
        assert_eq!(TokenSuite::try_from(id), Err(TokenSuiteError::Unknown(id)));
    }
}
