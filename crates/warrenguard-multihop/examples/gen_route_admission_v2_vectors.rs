//! (Re-)generate the frozen route admission `v2` vectors
//! (`vectors/route_admission_v2.json`): the X-Wing route KEM key, an anchor
//! registration and a route locator sealed with fixed encapsulation seeds,
//! the openings every opener must refuse, and the control messages that
//! carry a `v2` blob (the dated `v2` route request and the parts of an
//! anchor registration).
//!
//! Run:
//! ```sh
//! ./scripts/dev/cargo-test-nofw.sh run -p warrenguard-multihop \
//!   --features pq-hpke --example gen_route_admission_v2_vectors -- <out.json>
//! ```
//!
//! Writes a single JSON object to the path given, or to stdout. The seeds are part of the frozen
//! contract; the signing seed, anchor secret, serial and exit ids are those
//! of `vectors/route_admission_v1.json`, so the derived identifiers repeat.
// A vector generator derives with the primitive itself, so the replay checks
// the suite's wrapper against an independent derivation.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

#[cfg(not(feature = "pq-hpke"))]
fn main() {
    eprintln!("re-run with --features pq-hpke");
}

#[cfg(feature = "pq-hpke")]
fn main() {
    use serde_json::json;
    use warrenguard_multihop::route_admission::{
        ROUTE_ANCHOR_INFO_V2, ROUTE_KEM_INFO_V2, ROUTE_LOCATOR_INFO_V2, seal_route_v2_with_seeds,
    };
    use warrenguard_multihop::{
        ExitId, ROUTE_ADMISSION_V2_SUITE, ROUTE_ANCHOR_MAX_PARTS, ROUTE_ANCHOR_PART_LEN,
        RouteAnchorRequestV2, RouteAnchorSecret, RouteKemSecretKeyV2, RouteSealError,
        SealedToApiV2, WarrenControlMessage, encode_control, sealed_to_api_v2_len,
    };
    use warrenguard_wire::{SESSION_TOKEN_LEN, SessionToken};

    fn h(bytes: impl AsRef<[u8]>) -> String {
        hex::encode(bytes)
    }
    fn cat(a: &[u8], b: &[u8]) -> Vec<u8> {
        [a, b].concat()
    }

    let signing_seed = [0x71u8; 32];
    let key_id = 1u8;
    let kem = RouteKemSecretKeyV2::derive(&signing_seed, key_id).expect("kem");
    let mut kem_info = ROUTE_KEM_INFO_V2.to_vec();
    kem_info.push(key_id);
    let xwing_seed = {
        let mut seed = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&[]), &signing_seed)
            .expand(&kem_info, &mut seed)
            .expect("hkdf");
        seed
    };

    let secret_bytes = [0x3cu8; 32];
    let secret = RouteAnchorSecret::from_bytes(secret_bytes);
    let serial = [0x5eu8; 32];
    let exit_id = ExitId::from_bytes([0xa2; 16]);
    let (anchor_m, anchor_x) = ([0x11u8; 32], [0x12u8; 32]);
    let (locator_m, locator_x) = ([0x21u8; 32], [0x22u8; 32]);

    let anchor = seal_route_v2_with_seeds(
        kem.public_key(),
        &secret,
        true,
        &serial,
        &anchor_m,
        &anchor_x,
    )
    .expect("seal anchor");
    let locator = seal_route_v2_with_seeds(
        kem.public_key(),
        &secret,
        false,
        exit_id.as_bytes(),
        &locator_m,
        &locator_x,
    )
    .expect("seal locator");
    assert_eq!(
        kem.open_anchor(&anchor, &serial)
            .expect("opens")
            .anchor_ref(),
        secret.anchor_ref()
    );
    assert_eq!(
        kem.open_locator(&locator, &exit_id)
            .expect("opens")
            .anchor_ref(),
        secret.anchor_ref()
    );

    let ct_len = ROUTE_ADMISSION_V2_SUITE.ciphertext_len();
    let seal_json = |blob: &SealedToApiV2,
                     info: &[u8],
                     bound_name: &str,
                     bound: &[u8],
                     m: &[u8; 32],
                     x: &[u8; 32]| {
        let bytes = blob.as_bytes();
        json!({
            bound_name: h(bound),
            "info_utf8": std::str::from_utf8(info).expect("utf8"),
            "aad_hex": h(cat(info, bound)),
            "mlkem_m_seed_hex": h(m),
            "x25519_eph_seed_hex": h(x),
            "kem_ct_hex": h(&bytes[3..3 + ct_len]),
            "sealed_secret_hex": h(&bytes[3 + ct_len..]),
            "sealed_hex": h(bytes),
        })
    };

    // Openings that must be refused.
    let refused = |name: &str, comment: &str, bytes: Vec<u8>, open_as: &str, bound: &[u8]| {
        let bound_name = if open_as == "anchor" {
            "serial_hex"
        } else {
            "exit_id_hex"
        };
        let parsed = SealedToApiV2::from_slice(&bytes);
        let refusal = match parsed {
            Err(RouteSealError::UnsupportedSuite) => "unsupported_suite",
            Err(RouteSealError::Malformed) => "malformed",
            Err(other) => panic!("unexpected parse error {other:?}"),
            Ok(blob) => {
                let opened = if open_as == "anchor" {
                    kem.open_anchor(&blob, bound.try_into().expect("serial"))
                } else {
                    kem.open_locator(&blob, &ExitId::from_bytes(bound.try_into().expect("id")))
                };
                match opened {
                    Err(RouteSealError::UnknownKeyId) => "unknown_key_id",
                    Err(RouteSealError::Open) => "open",
                    other => panic!("{name} must be refused, got {:?}", other.map(|_| ())),
                }
            }
        };
        json!({
            "name": name,
            "_comment": comment,
            "sealed_hex": h(&bytes),
            "open_as": open_as,
            bound_name: h(bound),
            "refusal": refusal,
        })
    };
    let mut flipped = locator.as_bytes().to_vec();
    *flipped.last_mut().expect("tag") ^= 0x01;
    let mut other_key_id = anchor.as_bytes().to_vec();
    other_key_id[2] = 2;
    let mut reserved_suite = anchor.as_bytes().to_vec();
    reserved_suite[..2].copy_from_slice(&3u16.to_be_bytes());
    let mut classical_suite = anchor.as_bytes().to_vec();
    classical_suite[..2].copy_from_slice(&1u16.to_be_bytes());
    let truncated = anchor.as_bytes()[..anchor.as_bytes().len() - 1].to_vec();
    let invalid_opens = vec![
        refused(
            "anchor_opened_with_another_serial",
            "The anchor blob is bound to the serial of the main session that sent it.",
            anchor.as_bytes().to_vec(),
            "anchor",
            &[0x5f; 32],
        ),
        refused(
            "locator_opened_by_another_exit",
            "A locator sealed for one exit opens only when that exit presents it.",
            locator.as_bytes().to_vec(),
            "locator",
            &[0xa3; 16],
        ),
        refused(
            "anchor_blob_presented_as_locator",
            "The labels separate the two uses: an anchor blob is never a locator.",
            anchor.as_bytes().to_vec(),
            "locator",
            exit_id.as_bytes(),
        ),
        refused(
            "unknown_key_id",
            "A blob naming a key id the opener does not hold is refused before any KEM work.",
            other_key_id,
            "anchor",
            &serial,
        ),
        refused(
            "locator_with_a_flipped_tag_byte",
            "Any altered byte fails the AEAD tag.",
            flipped,
            "locator",
            exit_id.as_bytes(),
        ),
        refused(
            "reserved_suite_id",
            "Suite 0x0003 is reserved: an unknown suite is refused at parse (rule R18).",
            reserved_suite,
            "anchor",
            &serial,
        ),
        refused(
            "classical_suite_id",
            "Suite 0x0001 is a known suite that route admission v2 does not seal under: refused at parse.",
            classical_suite,
            "anchor",
            &serial,
        ),
        refused(
            "truncated_blob",
            "A blob one byte short of its suite's length is malformed.",
            truncated,
            "anchor",
            &serial,
        ),
    ];

    // The control messages that carry a v2 blob.
    let t: u64 = 1_800_000_000;
    let control = |name: &str, comment: &str, msg: &WarrenControlMessage| {
        let bytes = encode_control(msg).expect("encode");
        json!({
            "name": name,
            "_comment": comment,
            "discriminant": bytes[2],
            "bytes_hex": h(&bytes),
        })
    };
    let route_request = WarrenControlMessage::IpRequestRouteV2Dated {
        prefer_ipv4: Some([10, 66, 0, 42]),
        wants_ipv6: true,
        route_locator: locator.clone(),
        wants_daita: false,
        client_unix_secs: t,
    };
    let registration = RouteAnchorRequestV2 {
        sealed_anchor: anchor.clone(),
        session_token: Some(SessionToken([0xcd; SESSION_TOKEN_LEN])),
    };
    let registration_body = postcard::to_stdvec(&registration).expect("encode");
    let request_id = 7u16;
    let parts: Vec<_> = registration
        .to_parts(request_id)
        .expect("parts")
        .iter()
        .enumerate()
        .map(|(i, part)| {
            control(
                &format!("route_anchor_request_part_{i}"),
                "One part of the registration above: request id, index, count, then the part's bytes length-prefixed.",
                part,
            )
        })
        .collect();

    let out = json!({
        "version": 2,
        "_comment": "Route admission by anchor v2 (warren-core doc 107 section 25, doc 119). Post-quantum seal under KemSuite 0x0002 (X-Wing, ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem; vectors/xwing_kem.json pins the KEM). The API route KEM key pair is the X-Wing key generated from the 32-byte seed HKDF-SHA256(salt empty, ikm = API signing key secret bytes, info = 'warren/route-kem/v2' || key_id) (SHAKE256(seed, 96) expands to the ML-KEM (d, z) and the X25519 scalar). A sealed blob (SealedToApiV2) is suite id (u16 big endian) || key_id (1 byte) || X-Wing ciphertext (ML-KEM ct 1088 || X25519 ephemeral 32) || ChaCha20-Poly1305 ciphertext of the 32-byte anchor secret || its 16-byte tag, 1171 bytes for suite 0x0002, with no length prefix. The AEAD key is HKDF-SHA256(salt empty, ikm = X-Wing shared secret, info = label), the nonce is 12 zero bytes (one key per encapsulation), the associated data is label || bound. The anchor registration uses label 'warren/route-anchor/v2' bound to the 32-byte token serial the main session holds; the route locator uses label 'warren/route-locator/v2' bound to the 16-byte exit id of the route exit. Each seal here takes its ML-KEM message seed and X25519 ephemeral scalar from the listed seeds instead of randomness, so the bytes are reproducible. The anchor secret, anchor_ref and route_serial are those of route_admission_v1.json: the seal version changes nothing above it. A v1 blob is exactly 81 bytes and names no suite; every other length is a v2 blob naming its suite, and an opener refuses a suite it does not seal under. Every invalid_opens case must be refused with the listed refusal. On the wire the locator rides the setup stream in IpRequestRouteV2Dated (discriminant 22, the IpRequestRouteDated layout with the locator as postcard bytes); the anchor registration is postcard(RouteAnchorRequestV2 { sealed_anchor: bytes, session_token: Option<354 bytes> }) split into parts of at most part_len bytes, at most max_parts, each an uplink datagram RouteAnchorRequestPart (discriminant 23: request_id varint, index u8, count u8, bytes), joined in index order by the exit. Synthetic inputs only.",
        "suite": {
            "kem_suite_id": ROUTE_ADMISSION_V2_SUITE.id(),
            "kem_ct_len": ct_len,
            "public_key_len": ROUTE_ADMISSION_V2_SUITE.public_key_len(),
        },
        "sealed_len": sealed_to_api_v2_len(ROUTE_ADMISSION_V2_SUITE),
        "kem_key": {
            "signing_seed_hex": h(signing_seed),
            "key_id": key_id,
            "hkdf_salt_hex": "",
            "hkdf_info_hex": h(&kem_info),
            "xwing_seed_hex": h(xwing_seed),
            "pk_hex": h(kem.public_key().to_bytes()),
        },
        "anchor_secret_hex": h(secret_bytes),
        "anchor_seal": seal_json(&anchor, ROUTE_ANCHOR_INFO_V2, "serial_hex", &serial, &anchor_m, &anchor_x),
        "locator_seal": seal_json(&locator, ROUTE_LOCATOR_INFO_V2, "exit_id_hex", exit_id.as_bytes(), &locator_m, &locator_x),
        "derived": {
            "anchor_ref_hex": h(secret.anchor_ref().as_bytes()),
            "exit_id_hex": h(exit_id.as_bytes()),
            "route_serial_hex": h(secret.anchor_ref().route_serial(&exit_id).as_bytes()),
        },
        "invalid_opens": invalid_opens,
        "control": {
            "route_request": control(
                "ip_request_route_v2_dated",
                "The dated route request carrying the locator above.",
                &route_request,
            ),
            "anchor_registration": {
                "part_len": ROUTE_ANCHOR_PART_LEN,
                "max_parts": ROUTE_ANCHOR_MAX_PARTS,
                "request_id": request_id,
                "session_token_hex": h([0xcdu8; SESSION_TOKEN_LEN]),
                "body_hex": h(&registration_body),
                "parts": parts,
            },
        },
    });
    let json = serde_json::to_string_pretty(&out).expect("serialize");
    match std::env::args_os().nth(1) {
        Some(path) => std::fs::write(&path, format!("{json}\n")).expect("write the vector file"),
        None => println!("{json}"),
    }
}
