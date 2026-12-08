//! What the hybrid key exchange costs a client handshake, measured in process:
//! ClientHello bytes, Initial datagrams of the first QUIC flight, and the wall
//! time of a full handshake, for the list installed clients offer (the rustls
//! 0.23.46 ring default, X25519 first) against the engine's client list (the
//! hybrid, then X25519). The server is the exit's provider in every case.
//!
//! Ignored by default: it prints figures and its timings depend on the host.
//! Run by hand:
//! `cargo test --release -p warrenguard-tls --test handshake_cost -- --ignored --nocapture`.
//! The data plane is untouched: the key exchange runs once per handshake, and
//! the session keys it yields drive the same AEAD either way.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

const CA_DER: &[u8] = include_bytes!("fixtures/ca.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_KEY_DER: &[u8] = include_bytes!("fixtures/leaf_key.der");
const COVER_NAME: &str = "cover.example.com";
const ALPN_H3: &[u8] = b"h3";

fn installed_client_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![
            ring::kx_group::X25519,
            ring::kx_group::SECP256R1,
            ring::kx_group::SECP384R1,
        ],
        ..ring::default_provider()
    })
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(CA_DER.to_vec()))
        .expect("add test CA");
    roots
}

fn server_config() -> ServerConfig {
    let chain = vec![CertificateDer::from(LEAF_DER.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()));
    warrenguard_tls::build_server_rustls_config_x509(
        chain,
        key,
        warrenguard_tls::exit_server_crypto_provider(),
        &[ALPN_H3],
    )
    .expect("server config")
}

fn client_config(provider: Arc<CryptoProvider>) -> ClientConfig {
    warrenguard_tls::build_client_rustls_config_webpki(roots(), provider, &[ALPN_H3])
        .expect("client config")
}

/// Bytes of the TLS record carrying the ClientHello.
fn client_hello_bytes(client: &Arc<ClientConfig>) -> usize {
    let mut conn = ClientConnection::new(
        Arc::clone(client),
        ServerName::try_from(COVER_NAME).expect("name"),
    )
    .expect("client conn");
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).expect("write_tls");
    }
    out.len()
}

/// One full in-memory TLS 1.3 handshake, both sides' CPU only.
fn one_handshake(server: &Arc<ServerConfig>, client: &Arc<ClientConfig>) -> Duration {
    let started = Instant::now();
    let mut s = ServerConnection::new(Arc::clone(server)).expect("server conn");
    let mut c = ClientConnection::new(
        Arc::clone(client),
        ServerName::try_from(COVER_NAME).expect("name"),
    )
    .expect("client conn");
    while c.is_handshaking() || s.is_handshaking() {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).expect("client write");
        }
        let mut r = &buf[..];
        while !r.is_empty() {
            s.read_tls(&mut r).expect("server read");
        }
        s.process_new_packets().expect("server process");
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).expect("server write");
        }
        let mut r = &buf[..];
        while !r.is_empty() {
            c.read_tls(&mut r).expect("client read");
        }
        c.process_new_packets().expect("client process");
    }
    started.elapsed()
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

/// Datagrams and bytes of the first QUIC flight of `provider`'s client, sent
/// to a socket that never answers (PTO retransmissions excluded).
async fn first_flight(provider: Arc<CryptoProvider>) -> (usize, usize) {
    let tap = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("tap");
    let tap_addr = tap.local_addr().expect("tap addr");
    let cfg = warrenguard_tls::make_client_config_webpki(roots(), provider, &[ALPN_H3])
        .expect("quic client");
    let endpoint = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client");
    let mut connecting = endpoint
        .connect_with(cfg, tap_addr, COVER_NAME)
        .expect("connect");
    let driver = tokio::spawn(async move {
        let _ = (&mut connecting).await;
    });
    let mut sizes = Vec::new();
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), tap.recv_from(&mut buf))
        .await
        .expect("first datagram")
        .expect("recv");
    sizes.push(n);
    while let Ok(Ok((n, _))) =
        tokio::time::timeout(Duration::from_millis(250), tap.recv_from(&mut buf)).await
    {
        sizes.push(n);
    }
    driver.abort();
    endpoint.close(0u32.into(), b"");
    (sizes.len(), sizes.iter().sum())
}

/// One QUIC handshake over loopback to a server with the exit's provider.
async fn quic_handshake(server: &quinn::Endpoint, provider: Arc<CryptoProvider>) -> Duration {
    let addr = server.local_addr().expect("server addr");
    let cfg = warrenguard_tls::make_client_config_webpki(roots(), provider, &[ALPN_H3])
        .expect("quic client");
    let client = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client");
    let accept = {
        let server = server.clone();
        tokio::spawn(async move { server.accept().await.expect("incoming").await })
    };
    let started = Instant::now();
    let conn = client
        .connect_with(cfg, addr, COVER_NAME)
        .expect("connect")
        .await
        .expect("handshake");
    let elapsed = started.elapsed();
    let _ = accept.await;
    conn.close(0u32.into(), b"");
    client.wait_idle().await;
    elapsed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "measurement: prints handshake cost figures, timings depend on the host"]
async fn handshake_cost_before_and_after_the_hybrid() {
    const TLS_RUNS: usize = 400;
    const QUIC_RUNS: usize = 60;
    let server = Arc::new(server_config());
    let chain = vec![CertificateDer::from(LEAF_DER.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()));
    let quic_server = quinn::Endpoint::server(
        warrenguard_tls::make_server_config_x509(
            chain,
            key,
            warrenguard_tls::exit_server_crypto_provider(),
            &[ALPN_H3],
        )
        .expect("quic server"),
        (Ipv4Addr::LOCALHOST, 0).into(),
    )
    .expect("quic server bind");

    let mut hello = Vec::new();
    for (label, provider) in [
        (
            "installed (X25519, P-256, P-384)",
            installed_client_provider(),
        ),
        (
            "engine (X25519MLKEM768, X25519)",
            warrenguard_tls::default_crypto_provider(),
        ),
    ] {
        let client = Arc::new(client_config(Arc::clone(&provider)));
        let bytes = client_hello_bytes(&client);
        hello.push(bytes);
        // Warm up, then time.
        for _ in 0..20 {
            one_handshake(&server, &client);
        }
        let tls = median(
            (0..TLS_RUNS)
                .map(|_| one_handshake(&server, &client))
                .collect(),
        );
        let (datagrams, flight_bytes) = first_flight(Arc::clone(&provider)).await;
        let mut quic = Vec::with_capacity(QUIC_RUNS);
        for _ in 0..QUIC_RUNS {
            quic.push(quic_handshake(&quic_server, Arc::clone(&provider)).await);
        }
        let quic = median(quic);
        println!(
            "{label}: ClientHello record {bytes} B; first QUIC flight {datagrams} datagram(s), \
             {flight_bytes} B; in-memory TLS handshake median {tls:?} (n={TLS_RUNS}); \
             loopback QUIC handshake median {quic:?} (n={QUIC_RUNS})"
        );
    }
    assert!(
        hello[1] >= hello[0] + 1184,
        "the hybrid share adds at least the ML-KEM key to the ClientHello"
    );
    quic_server.close(0u32.into(), b"");
}
