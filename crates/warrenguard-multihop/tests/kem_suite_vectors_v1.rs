//! Replays the control vectors of `vectors/kem_suite_v1.json` (the shared
//! `warren-vectors` submodule): the setup refusal an exit sends when a setup
//! was sealed below its floor. Its registry is replayed by `warrenguard-suite`.

use serde::Deserialize;
use warrenguard_multihop::{
    SetupRefusalCode, WarrenControlMessage, encode_control, try_decode_control,
};

#[derive(Deserialize)]
struct File {
    schema: String,
    control: Control,
}

#[derive(Deserialize)]
struct Control {
    vectors: Vec<ControlVector>,
}

#[derive(Deserialize)]
struct ControlVector {
    name: String,
    discriminant: u8,
    reason_code: u8,
    bytes_hex: String,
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

fn expected_message(name: &str) -> WarrenControlMessage {
    match name {
        "setup_refused_seal_suite" => WarrenControlMessage::SetupRefused {
            reason_code: SetupRefusalCode::SealSuiteBelowFloor.code(),
        },
        other => panic!("unknown kem suite control vector name {other}"),
    }
}

#[test]
fn every_control_vector_encodes_and_decodes_byte_for_byte() {
    let file = load();
    assert_eq!(file.schema, "kem_suite/v1");
    assert!(!file.control.vectors.is_empty());
    for v in &file.control.vectors {
        let msg = expected_message(&v.name);
        let bytes = encode_control(&msg).expect("encode");
        assert_eq!(hex::encode(&bytes), v.bytes_hex, "{} drifted", v.name);
        assert_eq!(bytes[2], v.discriminant, "{} discriminant", v.name);
        let decoded = try_decode_control(&bytes)
            .expect("decode")
            .expect("a control message");
        assert_eq!(decoded, msg, "{} round trip", v.name);
        let WarrenControlMessage::SetupRefused { reason_code } = decoded else {
            panic!("{} is not a SetupRefused", v.name);
        };
        assert_eq!(reason_code, v.reason_code, "{} reason code", v.name);
    }
}

/// The registry's lengths are the ones the seal code reads and writes, so a
/// consumer that takes them from the registry sizes the real frames.
#[test]
fn the_registry_lengths_are_the_seal_code_lengths() {
    use warrenguard_multihop::{EncapsulatedKeyBytes, KemSuite};
    let x25519_key_len = std::mem::size_of::<EncapsulatedKeyBytes>();
    assert_eq!(KemSuite::Dhkem.public_key_len(), x25519_key_len);
    assert_eq!(KemSuite::Dhkem.ciphertext_len(), x25519_key_len);
    assert_eq!(
        KemSuite::XWing768.public_key_len(),
        warrenguard_multihop::MLKEM768_ENCAPS_KEY_LEN + x25519_key_len
    );
    #[cfg(feature = "pq-hpke")]
    {
        assert_eq!(
            KemSuite::XWing768.public_key_len(),
            warrenguard_multihop::XWING_MLKEM_EK_LEN + warrenguard_multihop::XWING_X25519_LEN
        );
        assert_eq!(
            KemSuite::XWing768.ciphertext_len(),
            warrenguard_multihop::XWING_CT_LEN
        );
    }
}
