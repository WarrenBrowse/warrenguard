//! Replays `vectors/bip39_wordlists_v1.json`: a recovery phrase written in any
//! of the ten BIP-39 wordlists opens its wallet, with the seed BIP-39 takes
//! from the phrase text, and the phrases a reader must refuse are refused.
//! Other products read the same phrases, so a wallet's seed here is the seed
//! there: the file is the contract between them.
#![cfg(feature = "bip39")]

use serde::Deserialize;
use warrenguard_identity::{derive_node_key, is_phrase_word, seed_from_mnemonic};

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

#[test]
fn every_word_of_an_accepted_phrase_is_a_phrase_word_as_typed() {
    let v = load();
    for vec in &v.accept {
        for word in vec.mnemonic.split_whitespace() {
            assert!(
                is_phrase_word(word),
                "{}: a word of an accepted phrase is not a phrase word",
                vec.name
            );
        }
    }
}

#[test]
fn a_word_is_judged_alone_so_each_word_of_a_mixed_phrase_is_a_phrase_word() {
    let v = load();
    let mixed = v
        .refuse
        .iter()
        .find(|r| r.name == "english_and_french_words_mixed")
        .expect("the mixed-lists vector");
    for word in mixed.mnemonic.split_whitespace() {
        assert!(
            is_phrase_word(word),
            "{}: a word is judged alone",
            mixed.name
        );
    }
}

#[test]
fn a_word_without_its_accents_a_misspelling_a_blank_or_two_words_is_not_a_phrase_word() {
    let v = load();
    let dropped = v
        .refuse
        .iter()
        .find(|r| r.name == "french_24_accents_dropped")
        .expect("the accents-dropped vector");
    assert!(dropped.mnemonic.split_whitespace().any(|w| w == "mineral"));
    assert!(!is_phrase_word("mineral"));
    assert!(is_phrase_word("min\u{e9}ral"));
    assert!(is_phrase_word("mine\u{301}ral"));
    assert!(!is_phrase_word("abandn"));
    assert!(!is_phrase_word(""));
    assert!(!is_phrase_word(" "));
    assert!(!is_phrase_word("abandon about"));
    assert!(!is_phrase_word(" abandon"));
}
