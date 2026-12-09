//! Replays the client cases of `vectors/client_floor_v1.json` (the shared
//! `warren-vectors` submodule): each signed floor a client reads, member by
//! member, through [`ClientFloors::apply_signed`], and the floors it holds
//! after each document.

use std::collections::BTreeMap;

use serde::Deserialize;
use warrenguard_transport::{
    ClientFloors, FloorChange, KemSuite, KxFloor, KxFloorChange, SignedFloorOutcome,
};

#[derive(Deserialize)]
struct File {
    schema: String,
    member: String,
    kx_floor_names: Vec<String>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    start: Floors,
    documents: Vec<Document>,
}

#[derive(Deserialize)]
struct Floors {
    min_seal_suite: u16,
    min_tls_kx: String,
}

#[derive(Deserialize)]
struct Document {
    client_floor_json: Option<String>,
    outcome: BTreeMap<String, String>,
    floors: Floors,
}

/// The member as a client reads it: an optional suite id and an optional
/// name, each refused alone when unreadable.
#[derive(Deserialize)]
struct Member {
    min_seal_suite: Option<u16>,
    min_tls_kx: Option<String>,
}

fn load() -> File {
    let path = format!(
        "{}/../../vectors/client_floor_v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("read vectors/client_floor_v1.json: {e}; run `git submodule update --init`")
    });
    serde_json::from_str(&raw).expect("parse client_floor_v1.json")
}

fn floors(floors: &Floors) -> ClientFloors {
    let seal = KemSuite::try_from(floors.min_seal_suite).expect("an implemented suite");
    let tls_kx = KxFloor::from_name(&floors.min_tls_kx).expect("a known floor");
    ClientFloors::compiled(seal, tls_kx)
}

fn seal_word(outcome: &SignedFloorOutcome) -> &'static str {
    match outcome.seal {
        None => "absent",
        Some(Ok(FloorChange::Raised { .. })) => "raised",
        Some(Ok(_)) => "kept",
        Some(Err(_)) => "refused",
    }
}

fn kx_word(outcome: &SignedFloorOutcome) -> &'static str {
    match outcome.tls_kx {
        None => "absent",
        Some(Ok(KxFloorChange::Raised { .. })) => "raised",
        Some(Ok(_)) => "kept",
        Some(Err(_)) => "refused",
    }
}

#[test]
fn the_key_exchange_floor_names_are_the_engine_names_weakest_first() {
    let file = load();
    assert_eq!(file.schema, "client_floor/v1");
    assert_eq!(file.member, "client_floor");
    let engine: Vec<&str> = KxFloor::ALL.iter().map(|floor| floor.name()).collect();
    assert_eq!(file.kx_floor_names, engine);
}

#[test]
fn every_client_case_applies_member_by_member_and_never_lowers_a_floor() {
    let file = load();
    assert!(!file.cases.is_empty());
    for case in &file.cases {
        let mut held = floors(&case.start);
        for (index, document) in case.documents.iter().enumerate() {
            let member = match &document.client_floor_json {
                None => Member {
                    min_seal_suite: None,
                    min_tls_kx: None,
                },
                Some(text) => serde_json::from_str(text).expect("member parses"),
            };
            let outcome = held.apply_signed(member.min_seal_suite, member.min_tls_kx.as_deref());
            let at = format!("{} document {index}", case.name);
            assert_eq!(
                Some(seal_word(&outcome)),
                document.outcome.get("min_seal_suite").map(String::as_str),
                "{at}: seal outcome"
            );
            assert_eq!(
                Some(kx_word(&outcome)),
                document.outcome.get("min_tls_kx").map(String::as_str),
                "{at}: key exchange outcome"
            );
            assert_eq!(held, floors(&document.floors), "{at}: floors held");
        }
    }
}
