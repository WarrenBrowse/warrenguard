//! Generates `vectors/custom_exit_string_v1.json`: the exit string a
//! self-hosted exit prints and a client pastes (`exit_string` module).
//!
//! `cargo run -p warrenguard-multihop --features pq-hpke --example
//! gen_custom_exit_string_v1 -- vectors/custom_exit_string_v1.json` (or to
//! stdout with no path).
//!
//! The valid strings come from the engine's writer; every refused string is
//! assembled here field by field, with its checksum computed by the
//! primitive itself, so the reader is judged on content and the refusals do
//! not depend on the writer they test. Every key is synthetic and derived
//! from fixed seeds.
// The checksum of a refused string is computed with the primitive itself, an
// oracle the suite's wrapper cannot move.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

#[cfg(not(feature = "pq-hpke"))]
fn main() {
    eprintln!("re-run with --features pq-hpke");
}

#[cfg(feature = "pq-hpke")]
fn main() {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use warrenguard_multihop::exit_string::{EXIT_STRING_PREFIX, ExitString};
    use warrenguard_multihop::{ExitId, KemSuite, SigAlg, XWingRecipientSecretKey};

    let exit_id = ExitId::from_bytes([0x3c; 16]);
    let identity = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32])
        .verifying_key()
        .to_bytes()
        .to_vec();
    let (_, seal) = XWingRecipientSecretKey::derive_deterministic(&[1; 32], &[2; 32], &[3; 32]);
    let hybrid = seal.to_xwing_public_bytes();
    let classical = seal.x25519_pubkey().to_vec();

    let checksummed = |mut body: Vec<u8>| {
        let mut hash = Sha256::new();
        hash.update(EXIT_STRING_PREFIX.as_bytes());
        hash.update(&body);
        body.extend_from_slice(&hash.finalize()[..4]);
        format!("{EXIT_STRING_PREFIX}{}", hex::encode(body))
    };
    let field = |id: u16, key: &[u8]| {
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(key.len()).expect("short").to_be_bytes());
        out.extend_from_slice(key);
        out
    };
    let hand_written =
        |identity_keys: &[(u16, &[u8])], seal_keys: &[(u16, &[u8])], extra: &[u8]| {
            let mut body = exit_id.as_bytes().to_vec();
            for keys in [identity_keys, seal_keys] {
                body.push(u8::try_from(keys.len()).expect("a few keys"));
                for (id, key) in keys {
                    body.extend(field(*id, key));
                }
            }
            body.extend_from_slice(extra);
            checksummed(body)
        };

    let valid = |name: &str, seal_keys: Vec<(KemSuite, Vec<u8>)>| {
        let string = ExitString::new(
            exit_id,
            vec![(SigAlg::FROZEN_FORMATS, identity.clone())],
            seal_keys.clone(),
        )
        .expect("synthetic keys pass their decoders")
        .write();
        json!({
            "name": name,
            "exit_id_hex": exit_id.to_hex(),
            "identity_keys": [
                { "sig_alg": SigAlg::FROZEN_FORMATS.id(), "public_key_hex": hex::encode(&identity) }
            ],
            "seal_keys": seal_keys
                .iter()
                .map(|(suite, key)| json!({ "kem_suite": suite.id(), "public_key_hex": hex::encode(key) }))
                .collect::<Vec<_>>(),
            "exit_string": string,
        })
    };

    let hybrid_id = KemSuite::FROZEN_HYBRID.id();
    let classical_id = KemSuite::FROZEN_CLASSICAL.id();
    let frozen_id = SigAlg::FROZEN_FORMATS.id();
    let good = hand_written(
        &[(frozen_id, &identity)],
        &[(classical_id, &classical)],
        &[],
    );

    // The first 12-bit coefficient of the ML-KEM key at 4095, above q = 3329.
    let mut unreduced = hybrid.clone();
    unreduced[0] = 0xff;
    unreduced[1] |= 0x0f;

    // The first byte pattern whose 32 bytes are no Ed25519 point encoding.
    let not_a_point = (0u8..=0x7f)
        .map(|b| [b; 32])
        .find(|bytes| ed25519_dalek::VerifyingKey::from_bytes(bytes).is_err())
        .expect("some y has no point");

    // y = 0, a point of order 4, and y = p, which an Ed25519 decoder reduces
    // to the same point: both decode, strict verification refuses both.
    let small_order = [0u8; 32];
    let mut small_order_non_canonical = [0xffu8; 32];
    small_order_non_canonical[0] = 0xed;
    small_order_non_canonical[31] = 0x7f;

    // A valid classical key other than the classical half of `hybrid`.
    let mut other_classical = classical.clone();
    other_classical[0] ^= 1;

    // Two seal keys announced, one given, under a valid checksum.
    let mut count_past_the_end = exit_id.as_bytes().to_vec();
    count_past_the_end.push(1);
    count_past_the_end.extend(field(frozen_id, &identity));
    count_past_the_end.push(2);
    count_past_the_end.extend(field(classical_id, &classical));

    let mut altered = good.clone();
    let last = altered.pop().expect("non-empty");
    altered.push(if last == '0' { '1' } else { '0' });

    let refused = |name: &str, string: String, reason: &str, comment: &str| json!({ "name": name, "exit_string": string, "reason": reason, "_comment": comment });
    let invalid = vec![
        refused(
            "wrong_prefix",
            good.replacen("wgexit1", "wgexit2", 1),
            "prefix",
            "a version this reader does not know",
        ),
        refused(
            "not_hex",
            format!("{EXIT_STRING_PREFIX}zz"),
            "encoding",
            "the payload is not hexadecimal",
        ),
        refused(
            "altered",
            altered,
            "checksum",
            "one digit of the checksum changed",
        ),
        refused(
            "truncated_paste",
            good[..good.len() - 2].to_string(),
            "checksum",
            "the last byte of the paste lost",
        ),
        refused(
            "reserved_kem_suite",
            hand_written(
                &[(frozen_id, &identity)],
                &[(KemSuite::RESERVED_IDS[0], &hybrid)],
                &[],
            ),
            "unknown_kem_suite",
            "a reserved suite number, valid checksum",
        ),
        refused(
            "unknown_kem_suite",
            hand_written(&[(frozen_id, &identity)], &[(0x7777, &classical)], &[]),
            "unknown_kem_suite",
            "a suite number the registry does not hold",
        ),
        refused(
            "unknown_sig_alg",
            hand_written(&[(0x0fff, &identity)], &[(classical_id, &classical)], &[]),
            "unknown_sig_alg",
            "a signature suite number the registry does not hold",
        ),
        refused(
            "post_quantum_key_fails_its_decoder",
            hand_written(&[(frozen_id, &identity)], &[(hybrid_id, &unreduced)], &[]),
            "seal_key_rejected",
            "the ML-KEM half carries a coefficient at or above q (FIPS 203 section 7.2)",
        ),
        refused(
            "seal_key_of_another_length",
            hand_written(&[(frozen_id, &identity)], &[(hybrid_id, &hybrid[1..])], &[]),
            "seal_key_length",
            "a hybrid key one byte short",
        ),
        refused(
            "identity_key_of_another_length",
            hand_written(
                &[(frozen_id, &identity[1..])],
                &[(classical_id, &classical)],
                &[],
            ),
            "identity_key_length",
            "an identity key one byte short",
        ),
        refused(
            "identity_key_not_a_point",
            hand_written(
                &[(frozen_id, &not_a_point)],
                &[(classical_id, &classical)],
                &[],
            ),
            "identity_key_rejected",
            "32 bytes that decode to no point",
        ),
        refused(
            "identity_key_of_small_order",
            hand_written(
                &[(frozen_id, &small_order)],
                &[(classical_id, &classical)],
                &[],
            ),
            "identity_key_rejected",
            "y = 0 decodes to a point of order 4, under which strict verification refuses every signature",
        ),
        refused(
            "identity_key_of_small_order_non_canonical",
            hand_written(
                &[(frozen_id, &small_order_non_canonical)],
                &[(classical_id, &classical)],
                &[],
            ),
            "identity_key_rejected",
            "y = p, which a decoder reduces to y = 0",
        ),
        refused(
            "count_runs_past_the_end",
            checksummed(count_past_the_end),
            "truncated",
            "two seal keys announced, one given, valid checksum",
        ),
        refused(
            "seal_keys_disagree",
            hand_written(
                &[(frozen_id, &identity)],
                &[(hybrid_id, &hybrid), (classical_id, &other_classical)],
                &[],
            ),
            "seal_keys_disagree",
            "the classical key is not the classical half of the hybrid key",
        ),
        refused(
            "no_identity_key",
            hand_written(&[], &[(classical_id, &classical)], &[]),
            "no_identity_key",
            "a client could not authenticate the exit",
        ),
        refused(
            "no_seal_key",
            hand_written(&[(frozen_id, &identity)], &[], &[]),
            "no_seal_key",
            "a client could not seal to the exit",
        ),
        refused(
            "duplicate_seal_key",
            hand_written(
                &[(frozen_id, &identity)],
                &[(classical_id, &classical), (classical_id, &classical)],
                &[],
            ),
            "duplicate_seal_key",
            "one suite listed twice",
        ),
        refused(
            "trailing_bytes",
            hand_written(
                &[(frozen_id, &identity)],
                &[(classical_id, &classical)],
                &[0],
            ),
            "trailing_bytes",
            "a byte after the last field, valid checksum",
        ),
    ];

    let doc = json!({
        "schema": "custom_exit_string/v1",
        "_comment": "The paste format of a self-hosted exit (warrenguard-multihop exit_string). Layout, integers big-endian: prefix || hex(body || checksum); body = exit id (16) || identity key count (u8) || {SigAlg u16 || length u16 || key} || seal key count (u8) || {KemSuite u16 || length u16 || key}; checksum = the first 4 bytes of SHA-256(prefix || body). No signature, no endpoint. A reader ignores whitespace (the Unicode White_Space characters), checks the checksum before any field, refuses an unknown or reserved registry number with a named reason, and checks every key with the decoder of its number; a frozen-suite identity key is decoded the way ed25519-dalek decodes it (y reduced modulo p) and refused when of small order. When both the hybrid and the classical seal keys are listed, the classical key must be the classical half of the hybrid key (an exit holds one). Synthetic keys from fixed seeds.",
        "prefix": EXIT_STRING_PREFIX,
        "checksum_len": 4,
        "valid": [
            valid(
                "hybrid_then_classical",
                vec![
                    (KemSuite::FROZEN_HYBRID, hybrid.clone()),
                    (KemSuite::FROZEN_CLASSICAL, classical.clone()),
                ],
            ),
            valid(
                "classical_only",
                vec![(KemSuite::FROZEN_CLASSICAL, classical.clone())],
            ),
            valid(
                "hybrid_only",
                vec![(KemSuite::FROZEN_HYBRID, hybrid.clone())],
            ),
        ],
        "invalid": invalid,
    });
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&doc).expect("serializes")
    );
    match std::env::args().nth(1) {
        Some(path) => std::fs::write(&path, text).expect("write the vector file"),
        None => print!("{text}"),
    }
}
