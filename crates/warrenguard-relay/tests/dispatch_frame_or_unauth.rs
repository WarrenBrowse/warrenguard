//! Tests for [`read_dispatch_frame_or_unauth`], the non-closing dispatch read
//! the unified dual-role dispatcher uses so a connection that completes the
//! cover-certificate handshake but is NOT a Warren client (an active prober)
//! can be handed to a decoy instead of being closed with a Warren-specific
//! code. Two properties matter:
//! 1. a well-formed Warren frame still routes (`DispatchFrame::Routed`);
//! 2. a non-Warren first stream yields `DispatchFrame::Unauthenticated` AND the
//!    connection stays ALIVE - the server can still answer on the handed-back
//!    send half, which a decoy needs to serve plausible content.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use warrenguard_config::ALPN_H3;
use warrenguard_multihop::{ExitId, WARREN_HPKE_VERSION, WarrenMultihopFrame, encode_frame};
use warrenguard_relay::{DispatchFrame, read_dispatch_frame_or_unauth};
use warrenguard_tls::{
    default_crypto_provider, make_client_config, make_server_config, name as tls_name,
};

const KNOWN_EXIT_ID_BYTES: [u8; 16] = [0xAA; 16];

fn det_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn dummy_frame(exit_id: ExitId) -> WarrenMultihopFrame {
    WarrenMultihopFrame {
        version: WARREN_HPKE_VERSION,
        exit_id,
        epoch: 0,
        seq: 0,
        encapsulated_key: [0xCC; 32],
        aead_tag: [0xDD; 16],
        ciphertext: vec![0xEE; 64],
    }
}

/// Bind a minimal RPK server endpoint on loopback and return it with its addr
/// and identity pubkey (the client encodes it as the SNI).
fn server_endpoint() -> (quinn::Endpoint, SocketAddr, warrenguard_tls::WarrenPubkey) {
    let key = det_signing_key(0x77);
    let cfg = make_server_config(&key, default_crypto_provider(), &[ALPN_H3])
        .expect("server config builds");
    let ep = quinn::Endpoint::server(cfg, (Ipv4Addr::LOCALHOST, 0).into()).expect("server binds");
    let addr = ep.local_addr().expect("local_addr after bind");
    let pubkey = warrenguard_tls::WarrenPubkey::from_bytes(*key.verifying_key().as_bytes());
    (ep, addr, pubkey)
}

async fn dial(addr: SocketAddr, pubkey: warrenguard_tls::WarrenPubkey) -> quinn::Connection {
    let client_cfg =
        make_client_config(default_crypto_provider(), &[ALPN_H3]).expect("client config builds");
    let mut ep =
        quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client endpoint binds");
    ep.set_default_client_config(client_cfg);
    let conn = ep
        .connect(addr, &tls_name::encode(pubkey))
        .expect("connect kicks off")
        .await
        .expect("handshake completes");
    // Keep the endpoint alive for the duration of the connection.
    Box::leak(Box::new(ep));
    conn
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn well_formed_frame_routes() {
    let (ep, addr, pubkey) = server_endpoint();
    let server = tokio::spawn(async move {
        let conn = ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        read_dispatch_frame_or_unauth(&conn).await
    });

    let conn = dial(addr, pubkey).await;
    let frame =
        encode_frame(&dummy_frame(ExitId::from_bytes(KNOWN_EXIT_ID_BYTES))).expect("frame encodes");
    let (mut send, _recv) = conn.open_bi().await.expect("open_bi");
    send.write_all(&frame).await.expect("write frame");
    send.finish().expect("finish");

    let outcome = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server completes")
        .expect("server task ok");
    match outcome {
        DispatchFrame::Routed { exit_id, .. } => {
            assert_eq!(exit_id, ExitId::from_bytes(KNOWN_EXIT_ID_BYTES));
        }
        other => panic!("expected Routed, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_warren_stream_is_unauthenticated_and_connection_stays_open() {
    let (ep, addr, pubkey) = server_endpoint();
    // The decoy payload the server writes back on the handed-back send half.
    const DECOY_REPLY: &[u8] = b"HTTP/3-ish decoy body";
    let server = tokio::spawn(async move {
        let conn = ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        let outcome = read_dispatch_frame_or_unauth(&conn).await;
        match outcome {
            DispatchFrame::Unauthenticated { mut send, bytes } => {
                // The connection must NOT have been closed: writing the decoy
                // reply and finishing must succeed and reach the client.
                send.write_all(DECOY_REPLY)
                    .await
                    .expect("decoy can still write");
                send.finish().expect("decoy can finish the stream");
                // Hold the connection open until the client has read the reply.
                tokio::time::sleep(Duration::from_millis(200)).await;
                bytes
            }
            other => panic!("expected Unauthenticated, got {other:?}"),
        }
    });

    let conn = dial(addr, pubkey).await;
    // A non-Warren request: bytes that cannot decode as a WarrenMultihopFrame.
    let probe = Arc::new(b"GET / HTTP/3 probe from a censor".to_vec());
    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    send.write_all(&probe).await.expect("write probe");
    send.finish().expect("finish probe");

    // The decoy must be able to answer on the same stream: proof the engine
    // left the connection alive instead of closing it.
    let reply = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(4096))
        .await
        .expect("read does not hang")
        .expect("decoy reply arrives on the live connection");
    assert_eq!(reply, DECOY_REPLY, "client must receive the decoy reply");

    let server_bytes = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server completes")
        .expect("server task ok");
    assert_eq!(
        server_bytes,
        probe.as_slice(),
        "the prober's request bytes are handed back verbatim for the decoy"
    );
}

/// The bytes a conformant HTTP/3 client writes first on its control stream.
fn h3_control_stream() -> Vec<u8> {
    // Stream type 0x00 (control) then an empty SETTINGS frame (type 0x04).
    vec![0x00, 0x04, 0x00]
}

/// An HTTP/3 HEADERS frame (type 0x01) with an opaque field section; a request
/// stream carries it and stays OPEN until the response has been consumed.
fn h3_request_frame() -> Vec<u8> {
    vec![0x01, 0x03, 0x00, 0x00, 0xcf]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_opening_a_uni_stream_is_http3_and_its_streams_are_handed_back() {
    let (ep, addr, pubkey) = server_endpoint();
    let server = tokio::spawn(async move {
        let conn = ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        let outcome = read_dispatch_frame_or_unauth(&conn).await;
        let DispatchFrame::Http3(mut peer) = outcome else {
            panic!("expected Http3, got {outcome:?}");
        };
        // The uni stream is handed back with nothing consumed: the HTTP/3
        // server reads the control prelude itself.
        let control = tokio::time::timeout(Duration::from_secs(5), peer.uni.read_to_end(64))
            .await
            .expect("control stream readable")
            .expect("control stream read");
        // The request stream, whether it was already accepted here or is still
        // pending on the connection, is readable by the HTTP/3 server without
        // waiting for a finish the client never sends.
        let (mut send, mut recv, prefix) = match peer.request {
            Some(pending) => (pending.send, pending.recv, pending.bytes.to_vec()),
            None => {
                let (send, recv) = conn.accept_bi().await.expect("request stream");
                (send, recv, Vec::new())
            }
        };
        let mut request = prefix;
        while request.len() < h3_request_frame().len() {
            let mut chunk = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), recv.read(&mut chunk))
                .await
                .expect("request bytes arrive")
                .expect("read")
                .expect("stream open");
            request.extend_from_slice(&chunk[..n]);
        }
        // And the connection is alive: the server answers on the request stream.
        send.write_all(b"200").await.expect("response writes");
        send.finish().expect("response finishes");
        tokio::time::sleep(Duration::from_millis(200)).await;
        (control, request)
    });

    let conn = dial(addr, pubkey).await;
    let mut ctrl = conn.open_uni().await.expect("open control uni");
    ctrl.write_all(&h3_control_stream())
        .await
        .expect("write control prelude");
    ctrl.finish().expect("finish control (test only)");
    let (mut send, mut recv) = conn.open_bi().await.expect("open request bidi");
    send.write_all(&h3_request_frame())
        .await
        .expect("write request HEADERS");
    // Deliberately no finish: a CONNECT request stream lives on.
    let reply = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64))
        .await
        .expect("reply arrives")
        .expect("reply read");
    assert_eq!(reply, b"200");

    let (control, request) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server completes")
        .expect("server task ok");
    assert_eq!(
        control,
        h3_control_stream(),
        "the control stream is untouched"
    );
    assert_eq!(
        request,
        h3_request_frame(),
        "the request bytes are all there"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unfinished_request_stream_before_the_control_stream_is_still_http3() {
    let (ep, addr, pubkey) = server_endpoint();
    let server = tokio::spawn(async move {
        let conn = ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        read_dispatch_frame_or_unauth(&conn).await
    });

    let conn = dial(addr, pubkey).await;
    // The request arrives first and is left open; only later does the client
    // open its control stream. A finish-delimited read would have stalled on
    // the request until the setup deadline.
    let (mut send, _recv) = conn.open_bi().await.expect("open request bidi");
    send.write_all(&h3_request_frame())
        .await
        .expect("write request HEADERS");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut ctrl = conn.open_uni().await.expect("open control uni");
    ctrl.write_all(&h3_control_stream())
        .await
        .expect("write control prelude");

    let outcome = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server completes")
        .expect("server task ok");
    let DispatchFrame::Http3(peer) = outcome else {
        panic!("expected Http3, got {outcome:?}");
    };
    let pending = peer
        .request
        .expect("the already-read request is handed back");
    assert_eq!(
        pending.bytes.as_ref(),
        h3_request_frame().as_slice(),
        "the bytes read before classification travel with the stream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_request_that_arrived_with_the_control_stream_is_http3() {
    // A wrong classification here is a coin toss, so one connection proves
    // nothing: every attempt must come out HTTP/3.
    const ATTEMPTS: usize = 64;
    let (ep, addr, pubkey) = server_endpoint();
    let (delivered_tx, mut delivered_rx) = tokio::sync::mpsc::channel::<()>(1);
    let server = tokio::spawn(async move {
        let mut misread = Vec::new();
        for _ in 0..ATTEMPTS {
            let conn = ep
                .accept()
                .await
                .expect("incoming")
                .await
                .expect("server handshake");
            delivered_rx
                .recv()
                .await
                .expect("the client reports its streams delivered");
            match read_dispatch_frame_or_unauth(&conn).await {
                DispatchFrame::Http3(_) => {}
                DispatchFrame::Routed { .. } => misread.push("Routed"),
                DispatchFrame::Unauthenticated { .. } => misread.push("Unauthenticated"),
                DispatchFrame::NoStream => misread.push("NoStream"),
            }
        }
        misread
    });

    let mut held = Vec::with_capacity(ATTEMPTS);
    for _ in 0..ATTEMPTS {
        let conn = dial(addr, pubkey).await;
        let mut ctrl = conn.open_uni().await.expect("open control uni");
        ctrl.write_all(&h3_control_stream())
            .await
            .expect("write control prelude");
        ctrl.finish().expect("finish control (test only)");
        // A GET is finished at once, as a page fetch or a prober's request is.
        let (mut send, recv) = conn.open_bi().await.expect("open request bidi");
        send.write_all(&h3_request_frame())
            .await
            .expect("write request HEADERS");
        send.finish().expect("finish request");
        // Both streams acknowledged: both wait on the server, in full, when it
        // classifies the peer.
        ctrl.stopped().await.expect("control stream acknowledged");
        send.stopped().await.expect("request stream acknowledged");
        delivered_tx.send(()).await.expect("server listening");
        held.push((conn, ctrl, send, recv));
    }

    let misread = tokio::time::timeout(Duration::from_secs(60), server)
        .await
        .expect("server completes")
        .expect("server task ok");
    assert!(
        misread.is_empty(),
        "{} of {ATTEMPTS} HTTP/3 peers were not classified HTTP/3, first: {:?}",
        misread.len(),
        misread.first()
    );
}
