//! Replays the registry of `vectors/kem_suite_v1.json` (the shared
//! `warren-vectors` submodule). Every implementation must agree on these ids;
//! a failure means a registry entry moved.

use serde::Deserialize;
use warrenguard_suite::{KemSuite, KemSuiteError};

#[derive(Deserialize)]
struct File {
    schema: String,
    registry: Vec<Entry>,
    unknown_ids: Vec<u16>,
    strongest_implemented: u16,
}

#[derive(Deserialize)]
struct Entry {
    id: u16,
    text_id: Option<String>,
    status: String,
    frame_version: Option<u8>,
}

fn load() -> File {
    let path = format!(
        "{}/../../vectors/kem_suite_v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("read vectors/kem_suite_v1.json: {e}; run `git submodule update --init`")
    });
    serde_json::from_str(&raw).expect("parse kem_suite_v1.json")
}

#[test]
fn every_registry_entry_matches_the_corpus() {
    let file = load();
    assert_eq!(file.schema, "kem_suite/v1");
    let mut implemented = Vec::new();
    for entry in &file.registry {
        match entry.status.as_str() {
            "implemented" => {
                let suite = KemSuite::try_from(entry.id).expect("implemented id");
                assert_eq!(suite.id(), entry.id);
                assert_eq!(Some(suite.text_id()), entry.text_id.as_deref());
                assert_eq!(Some(suite.frame_version()), entry.frame_version);
                implemented.push(suite);
            }
            "reserved" => {
                assert_eq!(
                    KemSuite::try_from(entry.id),
                    Err(KemSuiteError::Reserved(entry.id))
                );
                assert!(KemSuite::RESERVED_IDS.contains(&entry.id));
            }
            other => panic!("unknown registry status {other}"),
        }
    }
    assert_eq!(
        implemented,
        KemSuite::ALL,
        "implemented suites, weakest first"
    );
    assert_eq!(KemSuite::STRONGEST.id(), file.strongest_implemented);
}

#[test]
fn every_unknown_id_of_the_corpus_is_refused() {
    for id in load().unknown_ids {
        assert_eq!(KemSuite::try_from(id), Err(KemSuiteError::Unknown(id)));
    }
}
