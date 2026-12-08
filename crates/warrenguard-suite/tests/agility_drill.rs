//! The agility drill (plan rule R10) through the signature set and the
//! succession statement: a fictitious suite with sizes no real suite has
//! travels through both, and the only code it touched is the registry.

use warrenguard_suite::signature::{
    AnchorKey, HolderSeed, KeyClass, KeyPurpose, SignatureSet, SignedSuccession, SigningKey,
    SuccessionStatement, TrustAnchor,
};
use warrenguard_suite::{Family, PolicyRow, SigAlg, SigPolicy};

fn holder(label: u8, alg: SigAlg, purpose: KeyPurpose) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([label; 32]),
        KeyClass::new("root").expect("a class"),
        alg,
        purpose,
    )
    .expect("a key")
}

fn anchor_keys(keys: &[&SigningKey]) -> Vec<AnchorKey> {
    keys.iter()
        .map(|key| AnchorKey {
            key: key.public_key().clone(),
            purpose: key.purpose(),
        })
        .collect()
}

fn succession_row() -> PolicyRow {
    PolicyRow::new(
        SigPolicy::HybridWithHashAnchor,
        vec![SigAlg::ANCHOR, SigAlg::AgilityDrill],
        vec![
            SigAlg::ANCHOR,
            SigAlg::AgilityDrill,
            SigAlg::OPERATOR_HASH_ANCHOR,
        ],
        Vec::new(),
    )
    .expect("a row")
}

#[test]
fn the_drill_suite_is_read_from_the_registry_with_its_own_sizes() {
    let alg = SigAlg::try_from(0xff01).expect("the drill id is readable in a drill build");
    assert_eq!(SigAlg::from_text_id("agility_drill"), Ok(alg));
    assert_eq!(alg.public_key_len(), 4099);
    assert_eq!(alg.max_signature_len(), 7001);
    assert_eq!(
        alg.families(),
        &[Family::DrillPostQuantum, Family::DrillClassical]
    );
    let key = holder(1, alg, KeyPurpose::Objects);
    assert_eq!(key.public_key().as_bytes().len(), 4099);
    let signature = key.sign(b"body", &[0; 32]).expect("a signature");
    assert_eq!(signature.len(), 7001);
    assert!(key.public_key().verify(b"body", &signature));
    assert!(!key.public_key().verify(b"other", &signature));
}

#[test]
fn a_set_signed_by_the_drill_suite_round_trips_and_meets_the_hybrid_policy() {
    let key = holder(2, SigAlg::AgilityDrill, KeyPurpose::Objects);
    let mut set = SignatureSet::default();
    set.sign(&key, b"document", &[7; 32]).expect("signed");
    let binary = SignatureSet::decode(&set.encode().expect("encodable")).expect("decodable");
    let json = SignatureSet::from_json_entries(&set.to_json_entries()).expect("readable");
    assert_eq!(binary, set);
    assert_eq!(json, set);
    let row = PolicyRow::new(
        SigPolicy::Hybrid,
        vec![SigAlg::AgilityDrill],
        vec![SigAlg::AgilityDrill],
        Vec::new(),
    )
    .expect("a row");
    let anchor = TrustAnchor::new(b"drill".to_vec(), 1, anchor_keys(&[&key]));
    anchor
        .verify_object(&row, b"document", &json)
        .expect("the drill suite alone covers both classes of its families");
}

#[test]
fn the_drill_suite_passes_through_a_succession_statement() {
    // Generation 1: the anchor's composite and its hash-based key. The
    // statement to generation 2 moves the anchor onto the drill suite, and
    // the statement to generation 3 is signed by the drill key: a client
    // holding generation 1 replays both and then verifies a drill-signed
    // object.
    let composite = holder(3, SigAlg::ANCHOR, KeyPurpose::Objects);
    let hash = holder(4, SigAlg::OPERATOR_HASH_ANCHOR, KeyPurpose::SuccessionOnly);
    let drill = holder(5, SigAlg::AgilityDrill, KeyPurpose::Objects);
    let drill_next = holder(6, SigAlg::AgilityDrill, KeyPurpose::Objects);
    let subject = b"warren/drill/root".to_vec();
    let to_two = SignedSuccession::sign(
        &SuccessionStatement {
            subject: subject.clone(),
            generation: 2,
            keys: anchor_keys(&[&drill, &hash]),
        },
        &[(&composite, [1; 32]), (&hash, [2; 32])],
    )
    .expect("signed")
    .encode();
    let to_three = SignedSuccession::sign(
        &SuccessionStatement {
            subject: subject.clone(),
            generation: 3,
            keys: anchor_keys(&[&drill_next, &hash]),
        },
        &[(&drill, [3; 32]), (&hash, [4; 32])],
    )
    .expect("signed")
    .encode();
    let mut anchor = TrustAnchor::new(subject, 1, anchor_keys(&[&composite, &hash]));
    anchor
        .replay(
            &succession_row(),
            [to_two.as_slice(), to_three.as_slice()],
        )
        .expect("both statements replay");
    assert_eq!(anchor.generation(), 3);

    let mut set = SignatureSet::default();
    set.sign(&drill_next, b"object", &[5; 32]).expect("signed");
    let object_row = PolicyRow::new(
        SigPolicy::Hybrid,
        vec![SigAlg::AgilityDrill],
        vec![SigAlg::AgilityDrill],
        Vec::new(),
    )
    .expect("a row");
    anchor
        .verify_object(&object_row, b"object", &set)
        .expect("the generation-3 drill key signs for the anchor");
}
