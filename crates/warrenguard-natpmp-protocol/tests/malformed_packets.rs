//! NAT-PMP wire parser must
//! refuse malformed packets cleanly rather than panic. The protocol
//! runs on UDP and accepts unsolicited packets from any source on
//! the tunnel side; an attacker who can reach the gateway IP on
//! port 5351 can spray garbage to harvest a denial-of-service.
//!
//! The 588-LOC `warrenguard-natpmp-protocol` crate did not have a fuzz
//! / proptest harness on its decoders. This file fills the gap with
//! a high-iteration proptest that exercises both `parse_request`
//! and `parse_response` against arbitrary bytes.

use proptest::prelude::*;
use warrenguard_natpmp_protocol::{
    CREDENTIAL_TRAILER_MAGIC, MAP_REQUEST_LEN, MAX_CREDENTIAL_LEN, credential_trailer,
    parse_request, parse_response,
};

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 4096,
        ..ProptestConfig::default()
    })]

    /// `parse_request` must never panic on arbitrary input. RFC 6886
    /// requires the server to silently drop malformed packets;
    /// surfacing as `Err` lets the caller log and move on.
    #[test]
    fn parse_request_does_not_panic_on_arbitrary_input(bytes in proptest::collection::vec(any::<u8>(), 0..=512)) {
        let _ = parse_request(&bytes);
    }

    /// Same contract for `parse_response`.
    #[test]
    fn parse_response_does_not_panic_on_arbitrary_input(bytes in proptest::collection::vec(any::<u8>(), 0..=512)) {
        let _ = parse_response(&bytes);
    }
}

// ---- Concrete malformed packet anchors ------------------------------------

#[test]
fn empty_buffer_returns_truncated_err() {
    let err = parse_request(&[]).expect_err("empty must be rejected");
    let _ = format!("{err:?}");
}

#[test]
fn one_byte_buffer_is_truncated() {
    // RFC 6886 minimum request = 2 bytes (version + opcode). A 1-byte
    // packet must surface as `Err`, not panic.
    let _ = parse_request(&[0]).expect_err("1-byte truncated must be Err");
}

#[test]
fn future_version_byte_is_rejected() {
    // version != 0 must be refused (RFC 6886 reserves byte 0 for
    // version 0 and warrenguard-natpmp-protocol does not implement PCP).
    let _ = parse_request(&[0xFF, 0x00]).expect_err("future version must be Err");
}

#[test]
fn unknown_opcode_is_rejected() {
    // version 0 (OK), opcode 0x42 (= not in {0, 1, 2}).
    let _ = parse_request(&[0x00, 0x42]).expect_err("unknown opcode must be Err");
}

// ---- Credential trailer ----------------------------------------------------

/// A map request of any bytes followed by a trailer whose magic, declared
/// length and body are all chosen by the peer.
fn request_with_trailer() -> impl Strategy<Value = Vec<u8>> {
    (
        proptest::collection::vec(any::<u8>(), MAP_REQUEST_LEN),
        prop_oneof![Just(CREDENTIAL_TRAILER_MAGIC), any::<u16>()],
        any::<u16>(),
        proptest::collection::vec(any::<u8>(), 0..=MAX_CREDENTIAL_LEN + 64),
    )
        .prop_map(|(head, magic, len, body)| {
            let mut buf = head;
            buf.extend_from_slice(&magic.to_be_bytes());
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(&body);
            buf
        })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 4096,
        ..ProptestConfig::default()
    })]

    /// The trailer is read from every map request a tunnel client sends: a
    /// malformed one reads as no credential, never as a panic.
    #[test]
    fn credential_trailer_does_not_panic_on_arbitrary_input(
        bytes in proptest::collection::vec(any::<u8>(), 0..=2048)
    ) {
        let _ = credential_trailer(&bytes);
    }

    /// Inputs that reach the length check: the magic is right half the time
    /// and the declared length is the peer's, so a length past the body must
    /// read as no credential rather than an out-of-bounds slice.
    #[test]
    fn credential_trailer_never_reads_past_the_buffer(bytes in request_with_trailer()) {
        if let Some(credential) = credential_trailer(&bytes) {
            prop_assert!(credential.len() <= MAX_CREDENTIAL_LEN, "a credential past the cap is refused");
            prop_assert!(
                credential.len() <= bytes.len().saturating_sub(MAP_REQUEST_LEN + 4),
                "the credential is a slice of the trailer body"
            );
        }
    }
}
