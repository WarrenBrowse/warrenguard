//! Replays `vectors/custom_exit_string_v1.json` (the shared `warren-vectors`
//! submodule): the engine writes every valid exit string from its fields,
//! reads it back to the same keys, and refuses every invalid one with the
//! reason code the file names. A failure means the paste format moved.
#![cfg(feature = "pq-hpke")]

use serde::Deserialize;
use warrenguard_multihop::exit_string::ExitString;
use warrenguard_multihop::{ExitId, KemSuite, SigAlg};

#[derive(Deserialize)]
struct File {
    schema: String,
    prefix: String,
    valid: Vec<Valid>,
    invalid: Vec<Invalid>,
}

#[derive(Deserialize)]
struct Valid {
    name: String,
    exit_id_hex: String,
    identity_keys: Vec<IdentityKey>,
    seal_keys: Vec<SealKey>,
    exit_string: String,
}

#[derive(Deserialize)]
struct IdentityKey {
    sig_alg: u16,
    public_key_hex: String,
}

#[derive(Deserialize)]
struct SealKey {
    kem_suite: u16,
    public_key_hex: String,
}

#[derive(Deserialize)]
struct Invalid {
    name: String,
    exit_string: String,
    reason: String,
}

fn load() -> File {
    let path = format!(
        "{}/../../vectors/custom_exit_string_v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("read vectors/custom_exit_string_v1.json: {e}; run `git submodule update --init`")
    });
    serde_json::from_str(&text).expect("the vector file parses")
}

#[test]
fn the_engine_writes_and_reads_every_valid_exit_string_of_the_vector() {
    let file = load();
    assert_eq!(file.schema, "custom_exit_string/v1");
    assert_eq!(
        file.prefix,
        warrenguard_multihop::exit_string::EXIT_STRING_PREFIX
    );
    assert!(!file.valid.is_empty());
    for case in &file.valid {
        let exit_id = ExitId::from_hex(&case.exit_id_hex).expect("exit id");
        let identity: Vec<(SigAlg, Vec<u8>)> = case
            .identity_keys
            .iter()
            .map(|k| {
                (
                    SigAlg::try_from(k.sig_alg).expect("registry number"),
                    hex::decode(&k.public_key_hex).expect("hex"),
                )
            })
            .collect();
        let seal: Vec<(KemSuite, Vec<u8>)> = case
            .seal_keys
            .iter()
            .map(|k| {
                (
                    KemSuite::try_from(k.kem_suite).expect("registry number"),
                    hex::decode(&k.public_key_hex).expect("hex"),
                )
            })
            .collect();

        let written = ExitString::new(exit_id, identity.clone(), seal.clone())
            .unwrap_or_else(|e| panic!("{}: the writer refuses its keys: {e}", case.name))
            .write();
        assert_eq!(written, case.exit_string, "{}: the writer moved", case.name);

        let read = ExitString::read(&case.exit_string)
            .unwrap_or_else(|e| panic!("{}: the reader refuses it: {e}", case.name));
        assert_eq!(read.exit_id(), exit_id, "{}", case.name);
        assert_eq!(
            read.identity_keys()
                .map(|(alg, key)| (alg, key.to_vec()))
                .collect::<Vec<_>>(),
            identity,
            "{}",
            case.name
        );
        assert_eq!(
            read.seal_keys()
                .map(|(suite, key)| (suite, key.to_vec()))
                .collect::<Vec<_>>(),
            seal,
            "{}",
            case.name
        );
    }
}

#[test]
fn the_engine_refuses_every_invalid_exit_string_of_the_vector_with_its_reason() {
    let file = load();
    assert!(!file.invalid.is_empty());
    for case in &file.invalid {
        let verdict = ExitString::read(&case.exit_string).map(|_| ());
        assert_eq!(
            verdict.map_err(|e| e.reason()),
            Err(case.reason.as_str()),
            "{}",
            case.name
        );
    }
}
