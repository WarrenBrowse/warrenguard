//! Replays the DRAFT account-key vectors `vectors/drafts/key_derivation_v1.draft.json`.
//!
//! The file is not frozen: decision D15 of the crypto plan freezes it once an
//! implementation independent of Warren's code reproduces it. This test keeps
//! the crate and the draft in step meanwhile, and fails the day the file
//! leaves draft status, so whoever freezes it renames this replay with it.

mod common;

use common::{alg, bytes, load, text};
use warrenguard_suite::SigAlg;
use warrenguard_suite::signature::keys::derivation_labels;
use warrenguard_suite::signature::{HolderSeed, KeyClass, KeyPurpose, SigningKey};

#[test]
fn the_account_keys_match_the_draft() {
    let file = load("drafts/key_derivation_v1.draft.json");
    assert_eq!(text(&file["schema"]), "key_derivation/draft");
    assert_eq!(text(&file["status"]), "draft");
    for vector in file["vectors"].as_array().expect("vectors") {
        let name = text(&vector["name"]);
        let wallet: [u8; 32] = bytes(&vector["wallet_seed_hex"])
            .try_into()
            .expect("32 bytes");
        assert_eq!(bytes(&vector["bip39_seed_hex"])[..32], wallet, "{name}");
        let seed = HolderSeed::from_bytes(wallet);
        for (field, suite, purpose) in [
            ("composite", SigAlg::WALLET, KeyPurpose::Objects),
            (
                "account_anchor",
                SigAlg::ACCOUNT_HASH_ANCHOR,
                KeyPurpose::SuccessionOnly,
            ),
        ] {
            let entry = &vector[field];
            assert_eq!(alg(&entry["alg"]), suite, "{name} {field}");
            let (salt, info) = derivation_labels(KeyClass::IDENTITY, suite, purpose);
            assert_eq!(salt, text(&entry["hkdf_salt"]), "{name} {field}");
            assert_eq!(info, text(&entry["hkdf_info"]), "{name} {field}");
            let key = SigningKey::derive(&seed, KeyClass::IDENTITY, suite, purpose)
                .expect("a derivable suite");
            assert_eq!(
                key.public_key().as_bytes(),
                bytes(&entry["public_key_hex"]).as_slice(),
                "{name} {field}"
            );
            let from_material =
                SigningKey::from_key_material(suite, purpose, &bytes(&entry["key_material_hex"]))
                    .expect("material of the registry length");
            assert_eq!(
                from_material.public_key(),
                key.public_key(),
                "{name} {field}"
            );
        }
    }
}

#[test]
fn the_boundary_functions_match_the_draft() {
    let file = load("drafts/key_derivation_v1.draft.json");
    for boundary in file["boundary"].as_array().expect("boundary") {
        let suite = alg(&boundary["alg"]);
        let purpose = match text(&boundary["function"]) {
            "composite_from_64_bytes" => KeyPurpose::Objects,
            "slh_dsa_from_3n_bytes" => KeyPurpose::SuccessionOnly,
            other => panic!("unknown boundary function {other}"),
        };
        let key = SigningKey::from_key_material(suite, purpose, &bytes(&boundary["input_hex"]))
            .expect("input of the registry length");
        assert_eq!(
            key.public_key().as_bytes(),
            bytes(&boundary["public_key_hex"]).as_slice()
        );
    }
}
