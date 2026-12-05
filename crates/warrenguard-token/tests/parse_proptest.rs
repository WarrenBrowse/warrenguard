//! The token bytes a client presents are parsed and verified by the deployer
//! before anything else is known about the client, and the blinded request
//! is signed by the issuer as the client sent it. Neither path may panic on
//! bytes the client chose: a malformed token or request is an `Err`.

use std::sync::OnceLock;

use proptest::prelude::*;
use rand::SeedableRng;
use rand::rngs::StdRng;
use warrenguard_token::{
    AUTHENTICATOR_LEN, IssuerSecretKey, TOKEN_LEN, TOKEN_TYPE_BLIND_RSA, Token,
};

fn issuer() -> &'static IssuerSecretKey {
    static ISSUER: OnceLock<IssuerSecretKey> = OnceLock::new();
    ISSUER.get_or_init(|| {
        IssuerSecretKey::generate(&mut StdRng::seed_from_u64(0x5EED_70CE)).expect("keygen")
    })
}

/// A token of the exact length, the right type and this issuer's key id, so
/// parsing succeeds and verification reaches the RSA check with an
/// authenticator the client chose (zero, all ones, above the modulus).
fn token_for_this_issuer() -> impl Strategy<Value = Vec<u8>> {
    (
        proptest::collection::vec(any::<u8>(), 64),
        prop_oneof![
            proptest::collection::vec(any::<u8>(), AUTHENTICATOR_LEN),
            Just(vec![0u8; AUTHENTICATOR_LEN]),
            Just(vec![0xffu8; AUTHENTICATOR_LEN]),
        ],
    )
        .prop_map(|(nonce_and_digest, authenticator)| {
            let mut out = Vec::with_capacity(TOKEN_LEN);
            out.extend_from_slice(&TOKEN_TYPE_BLIND_RSA.to_be_bytes());
            out.extend_from_slice(&nonce_and_digest);
            out.extend_from_slice(issuer().public_key().key_id().as_bytes());
            out.extend_from_slice(&authenticator);
            out
        })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 4096,
        ..ProptestConfig::default()
    })]

    #[test]
    fn parse_does_not_panic_on_arbitrary_input(
        bytes in proptest::collection::vec(any::<u8>(), 0..=2048)
    ) {
        let _ = Token::parse(&bytes);
    }

    /// The right type at any length: a uniform input almost never carries
    /// the type, so this is the shape that reaches the field copies.
    #[test]
    fn parse_of_a_typed_input_of_any_length_does_not_panic(
        rest in proptest::collection::vec(any::<u8>(), 0..=2 * TOKEN_LEN)
    ) {
        let mut bytes = TOKEN_TYPE_BLIND_RSA.to_be_bytes().to_vec();
        bytes.extend_from_slice(&rest);
        prop_assert_eq!(Token::parse(&bytes).is_ok(), bytes.len() == TOKEN_LEN);
    }

    /// The exact length with a free type and free fields: the only input
    /// shape that gets past the length check.
    #[test]
    fn parse_of_a_token_sized_input_does_not_panic(
        bytes in proptest::collection::vec(any::<u8>(), TOKEN_LEN)
    ) {
        if let Ok(token) = Token::parse(&bytes) {
            prop_assert_eq!(&token.serialize()[..], &bytes[..], "parse keeps every byte");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
    })]

    #[test]
    fn a_forged_token_is_refused_without_a_panic(bytes in token_for_this_issuer()) {
        let token = Token::parse(&bytes).expect("a well-framed token parses");
        prop_assert!(
            issuer().public_key().verify_token(&token).is_err(),
            "an authenticator nobody signed must not verify"
        );
    }

    #[test]
    fn blind_sign_does_not_panic_on_an_arbitrary_request(
        request in proptest::collection::vec(any::<u8>(), 0..=600)
    ) {
        let _ = issuer().blind_sign(&request);
    }
}
