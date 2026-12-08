//! Replays the frozen account-key vectors `vectors/key_derivation_v1.json`.
//!
//! Every wallet derives its account keys this way for good (decision D15 of
//! the crypto plan): a phrase written down today must open the same account
//! keys in every later build, so a mismatch here is a broken wallet, never a
//! vector to update.

mod common;

use common::{alg, bytes, load, text};
use warrenguard_suite::SigAlg;
use warrenguard_suite::signature::keys::derivation_labels;
use warrenguard_suite::signature::{HolderSeed, KeyClass, KeyPurpose, SigningKey};

#[test]
fn a_phrase_derives_the_frozen_account_keys() {
    let file = load("key_derivation_v1.json");
    assert_eq!(text(&file["schema"]), "key_derivation/v1");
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
fn the_boundary_functions_match_the_frozen_vectors() {
    let file = load("key_derivation_v1.json");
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
