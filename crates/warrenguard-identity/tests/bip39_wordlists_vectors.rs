//! Replays `vectors/bip39_wordlists_v1.json`: a recovery phrase written in any
//! of the ten BIP-39 wordlists opens its wallet, with the seed BIP-39 takes
//! from the phrase text, and the phrases a reader must refuse are refused.
//! Other products read the same phrases, so a wallet's seed here is the seed
//! there: the file is the contract between them.
#![cfg(feature = "bip39")]

use serde::Deserialize;
use warrenguard_identity::{derive_node_key, seed_from_mnemonic};

#[derive(Deserialize)]
struct Vectors {
    accept: Vec<Accepted>,
    refuse: Vec<Refused>,
}

#[derive(Deserialize)]
struct Accepted {
    name: String,
    mnemonic: String,
    seed_hex: String,
    pubkey_hex: String,
}

#[derive(Deserialize)]
struct Refused {
    name: String,
    mnemonic: String,
}

fn load() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/bip39_wordlists_v1.json"
    );
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!("read vectors/bip39_wordlists_v1.json: {e}; run `git submodule update --init`")
    });
    serde_json::from_str(&raw).expect("parse vectors/bip39_wordlists_v1.json")
}

#[test]
fn a_phrase_in_any_bip39_wordlist_opens_the_wallet_its_text_seeds() {
    let v = load();
    assert!(
        v.accept.len() >= 10,
        "one accepted phrase per wordlist at least"
    );
    for vec in &v.accept {
        let seed = seed_from_mnemonic(&vec.mnemonic)
            .unwrap_or_else(|e| panic!("{}: refused a phrase every reader accepts: {e}", vec.name));
        assert_eq!(
            hex::encode(*seed),
            vec.seed_hex,
            "{}: the seed differs from the other readers'",
            vec.name
        );
        let pubkey_hex = hex::encode(derive_node_key(&seed).verifying_key().as_bytes());
        assert_eq!(
            pubkey_hex, vec.pubkey_hex,
            "{}: the wallet key differs",
            vec.name
        );
    }
}

#[test]
fn a_phrase_no_single_wordlist_holds_with_its_checksum_is_refused() {
    let v = load();
    assert!(!v.refuse.is_empty());
    for vec in &v.refuse {
        assert!(
            seed_from_mnemonic(&vec.mnemonic).is_err(),
            "{}: accepted a phrase the other readers refuse, which would open a wallet they cannot",
            vec.name
        );
    }
}
