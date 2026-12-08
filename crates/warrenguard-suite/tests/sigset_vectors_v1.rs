//! Replays `vectors/sigset_v1.json`: signature sets in both forms, and the
//! verdict of each set against an anchor and a policy row, refusal reason
//! included.

mod common;

use common::{anchor_keys, bytes, load, row, text};
use serde_json::Value;
use warrenguard_suite::signature::{
    EntryAlg, JsonSetEntry, SetRefusal, SignatureSet, Verification, evaluate,
};

fn verification(value: &Value) -> Verification {
    match text(value) {
        "objects" => Verification::Object,
        "succession" => Verification::Succession,
        other => panic!("unknown verification {other}"),
    }
}

fn check_verdict(name: &str, got: Result<(), SetRefusal>, verdict: &Value) {
    if verdict.as_str() == Some("valid") {
        assert_eq!(got, Ok(()), "{name}");
        return;
    }
    assert_eq!(text(&verdict["refused"]), "uncovered", "{name}");
    let refusal = got.expect_err(name);
    assert_eq!(
        refusal.requirement.text(),
        text(&verdict["requirement"]),
        "{name}"
    );
    assert_eq!(
        refusal.reason.to_string(),
        text(&verdict["reason"]),
        "{name}"
    );
    assert_eq!(
        refusal.to_string(),
        format!(
            "uncovered:{}:{}",
            text(&verdict["requirement"]),
            text(&verdict["reason"])
        ),
        "{name}"
    );
}

#[test]
fn every_set_returns_its_verdict() {
    let file = load("sigset_v1.json");
    assert_eq!(text(&file["schema"]), "sigset/v1");
    let body = bytes(&file["body_hex"]);
    let anchor = anchor_keys(&file["anchor"]);
    let cases = file["cases"].as_array().expect("cases");
    assert!(cases.len() >= 16);
    for case in cases {
        let name = text(&case["name"]);
        let encoded = bytes(&case["set_hex"]);
        let set = SignatureSet::decode(&encoded).expect(name);
        assert_eq!(set.encode().expect(name), encoded, "{name} re-encodes");
        let got = evaluate(
            &anchor,
            &row(&case["row"]),
            &body,
            &set,
            verification(&case["verify_as"]),
        );
        check_verdict(name, got, &case["verdict"]);
    }
}

#[test]
fn the_json_form_carries_the_same_set() {
    let file = load("sigset_v1.json");
    let body = bytes(&file["body_hex"]);
    let anchor = anchor_keys(&file["anchor"]);
    let mut seen = 0;
    for case in file["cases"].as_array().expect("cases") {
        let Some(json) = case.get("set_json") else {
            continue;
        };
        let name = text(&case["name"]);
        let entries: Vec<JsonSetEntry> = serde_json::from_value(json.clone()).expect(name);
        let set = SignatureSet::from_json_entries(&entries).expect(name);
        assert_eq!(set.to_json_entries(), entries, "{name} round-trips");
        let got = evaluate(
            &anchor,
            &row(&case["row"]),
            &body,
            &set,
            verification(&case["verify_as"]),
        );
        check_verdict(name, got, &case["verdict"]);
        seen += 1;
    }
    assert_eq!(seen, 1);
}

#[test]
fn a_json_entry_without_a_suite_is_malformed_and_an_unknown_one_is_ignored() {
    let file = load("sigset_v1.json");
    for case in file["json_entry_cases"]
        .as_array()
        .expect("json entry cases")
    {
        let name = text(&case["name"]);
        let got = serde_json::from_value::<JsonSetEntry>(case["entry"].clone())
            .ok()
            .and_then(|entry| SignatureSet::from_json_entries(&[entry]).ok());
        match text(&case["verdict"]) {
            "malformed" => assert!(got.is_none(), "{name}"),
            "ignored" => {
                let set = got.unwrap_or_else(|| panic!("{name} decodes"));
                assert!(
                    matches!(set.entries()[0].alg, EntryAlg::UnknownText(_)),
                    "{name} keeps the entry under its unknown text id"
                );
            }
            other => panic!("unknown verdict {other}"),
        }
    }
}

#[test]
fn binary_sets_decode_as_the_corpus_says() {
    let file = load("sigset_v1.json");
    for case in file["binary_cases"].as_array().expect("binary cases") {
        let name = text(&case["name"]);
        let got = SignatureSet::decode(&bytes(&case["set_hex"]));
        match text(&case["verdict"]) {
            "decodes" => assert!(got.is_ok(), "{name}"),
            "malformed" => assert!(got.is_err(), "{name}"),
            other => panic!("unknown verdict {other}"),
        }
    }
}
