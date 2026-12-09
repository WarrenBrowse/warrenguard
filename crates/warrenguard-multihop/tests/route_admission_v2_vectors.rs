//! Replays `vectors/route_admission_v2.json` (the shared `warren-vectors`
//! submodule): the X-Wing route KEM key, the anchor and locator seals at
//! fixed seeds, the openings every opener refuses, and the control messages
//! that carry a `v2` blob. Every implementation must reproduce these bytes;
//! a failure means the wire moved.

#![cfg(feature = "pq-hpke")]

use serde::Deserialize;
use warrenguard_multihop::route_admission::seal_route_v2_with_seeds;
use warrenguard_multihop::{
    ExitId, ROUTE_ADMISSION_V2_SUITE, ROUTE_ANCHOR_MAX_PARTS, ROUTE_ANCHOR_PART_LEN,
    RouteAnchorParts, RouteAnchorRequestV2, RouteAnchorSecret, RouteBlob, RouteKemSecretKeyV2,
    RouteSealError, SealedToApiV2, WarrenControlMessage, encode_control, sealed_to_api_v2_len,
    try_decode_control,
};

#[derive(Deserialize)]
struct File {
    version: u32,
    suite: Suite,
    sealed_len: usize,
    kem_key: KemKey,
    anchor_secret_hex: String,
    anchor_seal: Seal,
    locator_seal: Seal,
    derived: Derived,
    invalid_opens: Vec<Invalid>,
    control: Control,
}

#[derive(Deserialize)]
struct Suite {
    kem_suite_id: u16,
    kem_ct_len: usize,
    public_key_len: usize,
}

#[derive(Deserialize)]
struct KemKey {
    signing_seed_hex: String,
    key_id: u8,
    pk_hex: String,
}

#[derive(Deserialize)]
struct Seal {
    serial_hex: Option<String>,
    exit_id_hex: Option<String>,
    mlkem_m_seed_hex: String,
    x25519_eph_seed_hex: String,
    sealed_hex: String,
}

#[derive(Deserialize)]
struct Derived {
    anchor_ref_hex: String,
    exit_id_hex: String,
    route_serial_hex: String,
}

#[derive(Deserialize)]
struct Invalid {
    name: String,
    sealed_hex: String,
    open_as: String,
    serial_hex: Option<String>,
    exit_id_hex: Option<String>,
    refusal: String,
}

#[derive(Deserialize)]
struct Control {
    route_request: Message,
    anchor_registration: Registration,
}

#[derive(Deserialize)]
struct Message {
    bytes_hex: String,
}

#[derive(Deserialize)]
struct Registration {
    part_len: usize,
    max_parts: u8,
    request_id: u16,
    body_hex: String,
    parts: Vec<Message>,
}

fn load() -> File {
    let path = format!(
        "{}/../../vectors/route_admission_v2.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&raw).expect("parse")
}

fn bytes<const N: usize>(hex_str: &str) -> [u8; N] {
    hex::decode(hex_str)
        .expect("hex")
        .try_into()
        .expect("length")
}

#[test]
fn route_admission_v2_vectors_replay() {
    let file = load();
    assert_eq!(file.version, 2);
    assert_eq!(file.suite.kem_suite_id, ROUTE_ADMISSION_V2_SUITE.id());
    assert_eq!(
        file.suite.kem_ct_len,
        ROUTE_ADMISSION_V2_SUITE.ciphertext_len()
    );
    assert_eq!(
        file.suite.public_key_len,
        ROUTE_ADMISSION_V2_SUITE.public_key_len()
    );
    assert_eq!(
        file.sealed_len,
        sealed_to_api_v2_len(ROUTE_ADMISSION_V2_SUITE)
    );

    let kem =
        RouteKemSecretKeyV2::derive(&bytes(&file.kem_key.signing_seed_hex), file.kem_key.key_id)
            .expect("kem");
    assert_eq!(
        hex::encode(kem.public_key().to_bytes()),
        file.kem_key.pk_hex
    );

    let secret = RouteAnchorSecret::from_bytes(bytes(&file.anchor_secret_hex));
    let serial: [u8; 32] = bytes(file.anchor_seal.serial_hex.as_deref().expect("serial"));
    let exit_id = ExitId::from_bytes(bytes(
        file.locator_seal.exit_id_hex.as_deref().expect("exit id"),
    ));
    for (seal, anchor, bound) in [
        (&file.anchor_seal, true, &serial[..]),
        (&file.locator_seal, false, exit_id.as_bytes()),
    ] {
        let sealed = seal_route_v2_with_seeds(
            kem.public_key(),
            &secret,
            anchor,
            bound,
            &bytes(&seal.mlkem_m_seed_hex),
            &bytes(&seal.x25519_eph_seed_hex),
        )
        .expect("seal");
        assert_eq!(hex::encode(sealed.as_bytes()), seal.sealed_hex);
        let blob =
            SealedToApiV2::from_slice(&hex::decode(&seal.sealed_hex).expect("hex")).expect("parse");
        let opened = if anchor {
            kem.open_anchor(&blob, &serial)
        } else {
            kem.open_locator(&blob, &exit_id)
        }
        .expect("opens");
        assert_eq!(
            hex::encode(opened.anchor_ref().as_bytes()),
            file.derived.anchor_ref_hex
        );
    }
    assert_eq!(hex::encode(exit_id.as_bytes()), file.derived.exit_id_hex);
    assert_eq!(
        hex::encode(secret.anchor_ref().route_serial(&exit_id).as_bytes()),
        file.derived.route_serial_hex
    );

    for case in &file.invalid_opens {
        let raw = hex::decode(&case.sealed_hex).expect("hex");
        let refusal = match SealedToApiV2::from_slice(&raw) {
            Err(RouteSealError::UnsupportedSuite) => "unsupported_suite",
            Err(RouteSealError::Malformed) => "malformed",
            Err(other) => panic!("{}: unexpected parse error {other:?}", case.name),
            Ok(blob) => {
                let opened = match case.open_as.as_str() {
                    "anchor" => {
                        kem.open_anchor(&blob, &bytes(case.serial_hex.as_deref().expect("serial")))
                    }
                    _ => kem.open_locator(
                        &blob,
                        &ExitId::from_bytes(bytes(case.exit_id_hex.as_deref().expect("exit"))),
                    ),
                };
                match opened {
                    Err(RouteSealError::UnknownKeyId) => "unknown_key_id",
                    Err(RouteSealError::Open) => "open",
                    Err(other) => panic!("{}: unexpected error {other:?}", case.name),
                    Ok(_) => panic!("{} must be refused", case.name),
                }
            }
        };
        assert_eq!(refusal, case.refusal, "{}", case.name);
    }

    // The control messages.
    let request = hex::decode(&file.control.route_request.bytes_hex).expect("hex");
    let decoded = try_decode_control(&request)
        .expect("decode")
        .expect("control");
    let WarrenControlMessage::IpRequestRouteV2Dated { route_locator, .. } = &decoded else {
        panic!("a v2 route request, got {decoded:?}");
    };
    assert_eq!(
        hex::encode(route_locator.as_bytes()),
        file.locator_seal.sealed_hex
    );
    assert_eq!(encode_control(&decoded).expect("encode"), request);

    let registration = &file.control.anchor_registration;
    assert_eq!(registration.part_len, ROUTE_ANCHOR_PART_LEN);
    assert_eq!(registration.max_parts, ROUTE_ANCHOR_MAX_PARTS);
    let body = hex::decode(&registration.body_hex).expect("hex");
    let request: RouteAnchorRequestV2 = postcard::from_bytes(&body).expect("body");
    assert_eq!(
        RouteBlob::V2(request.sealed_anchor.clone()),
        RouteBlob::from_slice(&hex::decode(&file.anchor_seal.sealed_hex).expect("hex"))
            .expect("v2")
    );
    let parts = request.to_parts(registration.request_id).expect("parts");
    assert_eq!(parts.len(), registration.parts.len());
    let mut slot = RouteAnchorParts::default();
    let mut whole = None;
    for (part, expected) in parts.iter().zip(&registration.parts) {
        let encoded = encode_control(part).expect("encode");
        assert_eq!(hex::encode(&encoded), expected.bytes_hex);
        let WarrenControlMessage::RouteAnchorRequestPart {
            request_id,
            index,
            count,
            bytes,
        } = part
        else {
            panic!("a part");
        };
        whole = slot.accept(*request_id, *index, *count, bytes);
    }
    assert_eq!(whole, Some(request), "the parts join into the registration");
}
