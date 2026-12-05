//! `try_decode_control` reads the plaintext of every authenticated datagram
//! that starts with the control marker, on both ends of a tunnel. A client
//! chooses those bytes freely once its session is up, so the decoder must
//! answer `Err` or `Ok(None)` on anything malformed and never panic: with
//! `panic = "abort"` a panic stops every session of the process.

use proptest::prelude::*;
use warrenguard_multihop::{
    CONTROL_FIRST_BYTE, CONTROL_VERSION_V3, WarrenControlMessage, encode_control,
    try_decode_control,
};

/// The marker, a version that is right most of the time, then free bytes: a
/// uniform input reaches the postcard decoder once in 65 536 tries.
fn marked_plaintext() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![4 => Just(CONTROL_VERSION_V3), 1 => any::<u8>()],
        proptest::collection::vec(any::<u8>(), 0..=2048),
    )
        .prop_map(|(version, body)| {
            let mut out = Vec::with_capacity(2 + body.len());
            out.push(CONTROL_FIRST_BYTE);
            out.push(version);
            out.extend_from_slice(&body);
            out
        })
}

/// A valid control message with one byte overwritten and the tail possibly
/// cut, so the decoder walks deep into a well-formed variant before it meets
/// the damage.
fn damaged_valid_message() -> impl Strategy<Value = Vec<u8>> {
    let valid = encode_control(&WarrenControlMessage::IpAssign {
        ipv4: [10, 66, 0, 3],
        prefix_len: 24,
        gateway_ipv4: [10, 66, 0, 1],
        ipv6: Some([0xfd; 16]),
        prefix_len_v6: 64,
        gateway_ipv6: Some([0xfd; 16]),
        daita_spec: None,
    })
    .expect("a fixed IpAssign encodes");
    let len = valid.len();
    (2..len, any::<u8>(), 0..=len).prop_map(move |(at, byte, keep)| {
        let mut out = valid.clone();
        out[at] = byte;
        out.truncate(keep);
        out
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 4096,
        ..ProptestConfig::default()
    })]

    #[test]
    fn try_decode_control_does_not_panic_on_arbitrary_input(
        bytes in proptest::collection::vec(any::<u8>(), 0..=2048)
    ) {
        let _ = try_decode_control(&bytes);
    }

    /// Whatever the decoder accepts is one whole message: encoding it again
    /// and decoding that gives the same message back.
    #[test]
    fn a_marked_plaintext_decodes_to_a_message_or_an_error(bytes in marked_plaintext()) {
        if let Ok(Some(msg)) = try_decode_control(&bytes) {
            let again = encode_control(&msg).expect("a decoded message encodes");
            prop_assert_eq!(try_decode_control(&again).expect("re-decode"), Some(msg));
        }
    }

    #[test]
    fn a_damaged_valid_message_does_not_panic(bytes in damaged_valid_message()) {
        let _ = try_decode_control(&bytes);
    }
}
