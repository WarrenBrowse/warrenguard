//! Replays the registries of `vectors/sig_suite_v1.json`: every
//! implementation must agree on these ids, lengths, families, policies, key
//! ids and derivation labels; a failure means a registry entry moved.

mod common;

use common::{alg, bytes, load, purpose, text};
use warrenguard_suite::signature::keys::derivation_labels;
use warrenguard_suite::signature::{
    HolderSeed, KeyClass, KeyPurpose, PublicKey, SigningKey, bound_message,
};
use warrenguard_suite::{Family, SigAlg, SigAlgError, SigPolicy};

#[test]
fn every_registry_entry_matches_the_corpus() {
    let file = load("sig_suite_v1.json");
    assert_eq!(text(&file["schema"]), "sig_suite/v1");
    let registry = file["registry"].as_array().expect("registry");
    assert_eq!(
        registry.len(),
        SigAlg::ALL.len(),
        "the registry has no entry the crate lacks"
    );
    for entry in registry {
        let id = u16::try_from(entry["id"].as_u64().expect("id")).expect("u16");
        let suite = SigAlg::try_from(id).expect("an implemented id");
        assert_eq!(text(&entry["status"]), "implemented");
        assert_eq!(suite.id(), id);
        assert_eq!(suite.text_id(), text(&entry["text_id"]));
        assert_eq!(SigAlg::from_text_id(suite.text_id()), Ok(suite));
        let families: Vec<&str> = suite.families().iter().map(|f| f.text_id()).collect();
        assert_eq!(
            families,
            common::texts(&entry["families"]),
            "families of {id}"
        );
        assert_eq!(
            Some(suite.public_key_len() as u64),
            entry["public_key_len"].as_u64()
        );
        assert_eq!(
            Some(suite.max_signature_len() as u64),
            entry["max_signature_len"].as_u64()
        );
        assert_eq!(
            Some(suite.fixed_signature_len()),
            entry["fixed_signature_len"].as_bool()
        );
        assert_eq!(
            Some(suite.key_material_len() as u64),
            entry["key_material_len"].as_u64()
        );
        assert_eq!(
            suite.composite_label(),
            entry["rfc10073_label"].as_str(),
            "label of {id}"
        );
    }
}

#[test]
fn every_family_has_its_class() {
    let file = load("sig_suite_v1.json");
    let families = file["families"].as_array().expect("families");
    for entry in families {
        let family = Family::from_text_id(text(&entry["text_id"])).expect("a known family");
        assert_eq!(family.class().text_id(), text(&entry["class"]));
    }
}

#[test]
fn unknown_ids_and_text_ids_are_refused() {
    let file = load("sig_suite_v1.json");
    for id in file["unknown_ids"].as_array().expect("unknown ids") {
        let id = u16::try_from(id.as_u64().expect("id")).expect("u16");
        assert_eq!(SigAlg::try_from(id), Err(SigAlgError::Unknown(id)));
    }
    for id in common::texts(&file["unknown_text_ids"]) {
        let expected = if id.is_empty() {
            SigAlgError::Empty
        } else {
            SigAlgError::UnknownTextId
        };
        assert_eq!(SigAlg::from_text_id(id), Err(expected), "{id:?}");
    }
}

#[test]
fn every_policy_matches_the_corpus() {
    let file = load("sig_suite_v1.json");
    let policies = file["policies"].as_array().expect("policies");
    assert_eq!(policies.len(), SigPolicy::ALL.len());
    for entry in policies {
        let id = u16::try_from(entry["id"].as_u64().expect("id")).expect("u16");
        let policy = SigPolicy::try_from(id).expect("a known policy");
        assert_eq!(policy.text_id(), text(&entry["text_id"]));
        let clauses: Vec<Vec<String>> = policy
            .clauses()
            .iter()
            .map(|clause| clause.iter().map(|r| r.text()).collect())
            .collect();
        let expected: Vec<Vec<String>> = entry["clauses"]
            .as_array()
            .expect("clauses")
            .iter()
            .map(|clause| {
                common::texts(clause)
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            })
            .collect();
        assert_eq!(clauses, expected, "clauses of {id}");
    }
    for id in file["unknown_policy_ids"].as_array().expect("unknown ids") {
        let id = u16::try_from(id.as_u64().expect("id")).expect("u16");
        assert!(SigPolicy::try_from(id).is_err(), "{id}");
    }
}

#[test]
fn key_ids_and_the_bound_message_match_the_corpus() {
    let file = load("sig_suite_v1.json");
    for entry in file["key_ids"].as_array().expect("key ids") {
        let key = PublicKey::decode(alg(&entry["alg"]), &bytes(&entry["public_key_hex"]))
            .expect("the key decodes");
        assert_eq!(key.key_id().0.to_vec(), bytes(&entry["key_id_hex"]));
    }
    let bound = &file["bound_message"];
    assert_eq!(
        bound_message(&bytes(&bound["body_hex"])),
        bytes(&bound["bound_message_hex"])
    );
    assert!(bytes(&bound["bound_message_hex"]).starts_with(text(&bound["domain"]).as_bytes()));
}

#[test]
fn a_holder_derives_the_keys_of_the_corpus() {
    let file = load("sig_suite_v1.json");
    for entry in file["holder_key_derivation"]
        .as_array()
        .expect("derivations")
    {
        assert_eq!(text(&entry["key_class"]), "root");
        let class = KeyClass::new("root").expect("a class");
        let suite = alg(&entry["alg"]);
        let purpose: KeyPurpose = purpose(&entry["purpose"]);
        let (salt, info) = derivation_labels(class, suite, purpose);
        assert_eq!(salt, text(&entry["hkdf_salt"]));
        assert_eq!(info, text(&entry["hkdf_info"]));
        let seed: [u8; 32] = bytes(&entry["seed_hex"]).try_into().expect("32 bytes");
        let key = SigningKey::derive(&HolderSeed::from_bytes(seed), class, suite, purpose)
            .expect("a derivable suite");
        let public_key = bytes(&entry["public_key_hex"]);
        assert_eq!(key.public_key().as_bytes(), public_key.as_slice());
        let from_material =
            SigningKey::from_key_material(suite, purpose, &bytes(&entry["key_material_hex"]))
                .expect("material of the registry length");
        assert_eq!(from_material.public_key().as_bytes(), public_key.as_slice());
    }
}
