//! Replays `vectors/composite_sig_v1.json` (Warren's RFC 10073 composite
//! vectors, with their negative cases) and `vectors/rfc10073_composite_v1.json`
//! (the RFC's own Appendix E, copied unmodified).

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{alg, bytes, load, text};
use warrenguard_suite::SigAlg;
use warrenguard_suite::signature::backend::{ML_DSA, MlDsaBackend, MlDsaVariant};
use warrenguard_suite::signature::{KeyPurpose, PublicKey, SigningKey};

fn mldsa_variant(name: &str) -> Option<MlDsaVariant> {
    match name {
        "ML-DSA-65" => Some(MlDsaVariant::MlDsa65),
        "ML-DSA-87" => Some(MlDsaVariant::MlDsa87),
        _ => None,
    }
}

#[test]
fn every_composite_case_returns_its_verdict() {
    let file = load("composite_sig_v1.json");
    assert_eq!(text(&file["schema"]), "composite_sig/v1");
    let mut seen = 0;
    for combination in file["combinations"].as_array().expect("combinations") {
        let suite = alg(&combination["alg"]);
        let key = PublicKey::decode(suite, &bytes(&combination["public_key_hex"]))
            .expect("the key decodes");
        for case in combination["cases"].as_array().expect("cases") {
            let valid = case["valid"].as_bool().expect("a verdict");
            let got = key.verify(&bytes(&case["message_hex"]), &bytes(&case["signature_hex"]));
            assert_eq!(got, valid, "{} {}", suite.text_id(), text(&case["name"]));
            seen += 1;
        }
    }
    assert!(seen >= 28, "both combinations carry their negative cases");
}

#[test]
fn a_signer_reproduces_every_hedged_signature_byte_for_byte() {
    let file = load("composite_sig_v1.json");
    for combination in file["combinations"].as_array().expect("combinations") {
        let suite = alg(&combination["alg"]);
        let key = SigningKey::from_key_material(
            suite,
            KeyPurpose::Objects,
            &bytes(&combination["key_material_hex"]),
        )
        .expect("material of the registry length");
        assert_eq!(
            key.public_key().as_bytes(),
            bytes(&combination["public_key_hex"]).as_slice()
        );
        let mut reproduced = 0;
        for case in combination["cases"].as_array().expect("cases") {
            let Some(rnd) = case.get("rnd_hex") else {
                continue;
            };
            let rnd: [u8; 32] = bytes(rnd).try_into().expect("32 bytes");
            let signature = key
                .sign(&bytes(&case["message_hex"]), &rnd)
                .expect("a signature");
            assert_eq!(
                signature,
                bytes(&case["signature_hex"]),
                "{}",
                text(&case["name"])
            );
            reproduced += 1;
        }
        assert_eq!(reproduced, 2, "{}", suite.text_id());
    }
}

#[test]
fn an_mldsa_half_verifies_only_with_its_label_over_m_prime() {
    let file = load("composite_sig_v1.json");
    for combination in file["combinations"].as_array().expect("combinations") {
        for case in combination["component_cases"]
            .as_array()
            .expect("component cases")
        {
            // The traditional component has no entry point of its own here:
            // the Python reference holds that half's verdict.
            let Some(variant) = mldsa_variant(text(&case["component"])) else {
                continue;
            };
            let got = ML_DSA.verify(
                variant,
                &bytes(&case["public_key_hex"]),
                &bytes(&case["message_hex"]),
                &bytes(&case["ctx_hex"]),
                &bytes(&case["signature_hex"]),
            );
            assert_eq!(
                got,
                case["valid"].as_bool().expect("a verdict"),
                "{}",
                text(&case["name"])
            );
        }
    }
}

fn b64(value: &serde_json::Value) -> Vec<u8> {
    STANDARD
        .decode(text(value))
        .expect("base64 as the RFC prints it")
}

#[test]
fn the_rfc_10073_appendix_e_vectors_verify() {
    let file = load("rfc10073_composite_v1.json");
    assert_eq!(text(&file["schema"]), "rfc10073_composite/v1");
    let m = b64(&file["m"]);
    let ctx = b64(&file["ctx"]);
    let mut seen = 0;
    for case in file["tests"].as_array().expect("tests") {
        let pk = b64(&case["pk"]);
        let sk = b64(&case["sk"]);
        let s = b64(&case["s"]);
        let s_ctx = b64(&case["sWithContext"]);
        match text(&case["tcId"]) {
            "id-MLDSA65-Ed25519-SHA512" | "id-MLDSA87-ECDSA-P384-SHA512" => {
                let suite = if pk.len() == SigAlg::MlDsa65Ed25519.public_key_len() {
                    SigAlg::MlDsa65Ed25519
                } else {
                    SigAlg::MlDsa87EcdsaP384
                };
                let key = PublicKey::decode(suite, &pk).expect("the RFC key decodes");
                assert!(key.verify(&m, &s), "{}", suite.text_id());
                // Warren calls the composite with an empty context: the
                // signature made with ctx does not verify without it.
                assert!(!key.verify(&m, &s_ctx), "{}", suite.text_id());
                let mut other = m.clone();
                other.push(b'.');
                assert!(!key.verify(&other, &s), "{}", suite.text_id());
                if suite == SigAlg::MlDsa65Ed25519 {
                    // The RFC 4.2 private key is Warren's key material.
                    let signer = SigningKey::from_key_material(suite, KeyPurpose::Objects, &sk)
                        .expect("64 bytes");
                    assert_eq!(signer.public_key().as_bytes(), pk.as_slice());
                } else {
                    let seed: [u8; 32] = sk[..32].try_into().expect("an ML-DSA seed");
                    assert_eq!(ML_DSA.public_key(MlDsaVariant::MlDsa87, &seed), pk[..2592]);
                }
            }
            id @ ("id-ML-DSA-65" | "id-ML-DSA-87") => {
                let variant = mldsa_variant(&id[3..]).expect("a variant");
                let seed: [u8; 32] = sk.as_slice().try_into().expect("an ML-DSA seed");
                assert_eq!(ML_DSA.public_key(variant, &seed), pk, "{id}");
                assert!(ML_DSA.verify(variant, &pk, &m, &[], &s), "{id}");
                assert!(ML_DSA.verify(variant, &pk, &m, &ctx, &s_ctx), "{id}");
                assert!(!ML_DSA.verify(variant, &pk, &m, &[], &s_ctx), "{id}");
            }
            other => panic!("unexpected test case {other}"),
        }
        seen += 1;
    }
    assert_eq!(seen, 4);
}
