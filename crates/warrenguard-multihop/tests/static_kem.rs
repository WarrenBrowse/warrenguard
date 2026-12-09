//! Encapsulation to a static recipient key named by its `KemSuite`.
//!
//! The X-Wing suite is replayed against the official draft vectors
//! (`vectors/xwing_kem.json`) from the 32-byte key material, so a format
//! that seals to a derived recipient key gets the draft's key generation,
//! ciphertext and shared secret byte for byte.
//!
//! Only compiled with `--features pq-hpke`.
#![cfg(feature = "pq-hpke")]

use serde::Deserialize;
use warrenguard_multihop::KemSuite;
use warrenguard_multihop::static_kem::{StaticKemError, StaticKemPublicKey, StaticKemSecretKey};

#[derive(Deserialize)]
struct XWingFile {
    vectors: Vec<XWingVector>,
}

#[derive(Deserialize)]
struct XWingVector {
    seed_hex: String,
    eseed_hex: String,
    ss_hex: String,
    pk_hex: String,
    ct_hex: String,
}

fn read(rel: &str) -> String {
    let path = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {rel}: {e}; run `git submodule update --init`"))
}

fn vectors() -> Vec<XWingVector> {
    let file: XWingFile =
        serde_json::from_str(&read("vectors/xwing_kem.json")).expect("parse xwing vectors");
    file.vectors
}

#[test]
fn the_xwing_suite_replays_the_draft_vectors_from_the_key_material() {
    for (i, v) in vectors().iter().enumerate() {
        let seed = hex::decode(&v.seed_hex).expect("hex");
        let eseed: [u8; 64] = hex::decode(&v.eseed_hex)
            .expect("hex")
            .try_into()
            .expect("64 bytes");
        let secret = StaticKemSecretKey::from_key_material(KemSuite::XWing768, &seed)
            .expect("a key from 32 bytes");
        let public = secret.public_key();
        assert_eq!(
            hex::encode(public.to_bytes()),
            v.pk_hex,
            "vector {i}: public key"
        );

        let (ciphertext, sent) = public.encapsulate(&eseed).expect("encapsulate");
        assert_eq!(hex::encode(&ciphertext), v.ct_hex, "vector {i}: ciphertext");
        assert_eq!(
            hex::encode(sent.as_bytes()),
            v.ss_hex,
            "vector {i}: sender secret"
        );

        let opened = secret.decapsulate(&ciphertext).expect("decapsulate");
        assert_eq!(
            hex::encode(opened.as_bytes()),
            v.ss_hex,
            "vector {i}: recipient secret"
        );
    }
}

#[test]
fn another_recipient_derives_another_shared_secret_from_the_same_ciphertext() {
    let alice = StaticKemSecretKey::from_key_material(KemSuite::XWing768, &[1; 32]).expect("key");
    let bob = StaticKemSecretKey::from_key_material(KemSuite::XWing768, &[2; 32]).expect("key");
    let (ciphertext, sent) = alice
        .public_key()
        .encapsulate(&[7; 64])
        .expect("encapsulate");
    let wrong = bob
        .decapsulate(&ciphertext)
        .expect("ML-KEM rejects implicitly");
    assert_ne!(wrong.as_bytes(), sent.as_bytes());
}

#[test]
fn a_public_key_round_trips_through_its_suite_decoder() {
    let secret = StaticKemSecretKey::from_key_material(KemSuite::XWing768, &[3; 32]).expect("key");
    let bytes = secret.public_key().to_bytes();
    assert_eq!(bytes.len(), KemSuite::XWing768.public_key_len());
    let decoded = StaticKemPublicKey::decode(KemSuite::XWing768, &bytes).expect("decode");
    assert_eq!(decoded.suite(), KemSuite::XWing768);
    assert_eq!(decoded.to_bytes(), bytes);
}

#[test]
fn malformed_lengths_are_typed_refusals() {
    assert_eq!(
        StaticKemSecretKey::from_key_material(KemSuite::XWing768, &[3; 31]).err(),
        Some(StaticKemError::MaterialLength)
    );
    assert_eq!(
        StaticKemPublicKey::decode(KemSuite::XWing768, &[0; 1215]).err(),
        Some(StaticKemError::PublicKeyLength)
    );
    let secret = StaticKemSecretKey::from_key_material(KemSuite::XWing768, &[3; 32]).expect("key");
    assert_eq!(
        secret.decapsulate(&[0; 1119]).err(),
        Some(StaticKemError::CiphertextLength)
    );
}

#[test]
fn a_public_key_that_fails_its_decoder_is_refused_as_rejected_not_as_a_length() {
    let secret = StaticKemSecretKey::from_key_material(KemSuite::XWing768, &[3; 32]).expect("key");
    let mut bytes = secret.public_key().to_bytes();
    // Coefficient 0 of the post-quantum half set to q = 3329.
    bytes[0] = 0x01;
    bytes[1] = (bytes[1] & 0xF0) | 0x0D;
    assert_eq!(
        StaticKemPublicKey::decode(KemSuite::XWing768, &bytes).err(),
        Some(StaticKemError::PublicKeyRejected)
    );
}

#[test]
fn the_classical_suite_is_not_offered_for_a_static_recipient() {
    assert_eq!(
        StaticKemSecretKey::from_key_material(KemSuite::Dhkem, &[3; 32]).err(),
        Some(StaticKemError::UnsupportedSuite(KemSuite::Dhkem))
    );
    assert_eq!(
        StaticKemPublicKey::decode(KemSuite::Dhkem, &[9; 32]).err(),
        Some(StaticKemError::UnsupportedSuite(KemSuite::Dhkem))
    );
}

#[test]
fn key_types_render_no_key_material() {
    let secret = StaticKemSecretKey::from_key_material(KemSuite::XWing768, &[4; 32]).expect("key");
    let public = secret.public_key();
    let hex_public = hex::encode(public.to_bytes());
    for rendered in [format!("{secret:?}"), format!("{public:?}")] {
        assert!(!rendered.contains(&hex_public[..16]), "{rendered}");
        assert!(rendered.contains("XWing768"), "{rendered}");
    }
}
