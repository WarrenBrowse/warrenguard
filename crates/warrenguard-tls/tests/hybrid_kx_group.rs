//! The pure-Rust `X25519MLKEM768` group (RFC 10024) and the exit server
//! provider that accepts it.
//!
//! The independent implementation every result here is checked against is
//! rustls's own aws-lc-rs provider (a dev-dependency only): its hybrid group,
//! and its separate `MLKEM768` and `X25519` component groups. RFC 10024 ships
//! no known-answer vectors, so the byte order of shares and secret is pinned by
//! combining the aws-lc-rs components by hand, outside any hybrid code.
//!
//! Handshakes run in memory (no socket) except the QUIC one, which binds
//! loopback, and the live one, which is `#[ignore]`d.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs, ring};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, PeerMisbehaved, RootCertStore, ServerConfig,
    ServerConnection,
};
use warrenguard_tls::kx::X25519MLKEM768;

const CA_DER: &[u8] = include_bytes!("fixtures/ca.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_KEY_DER: &[u8] = include_bytes!("fixtures/leaf_key.der");
const COVER_NAME: &str = "cover.example.com";
const ALPN_H3: &[u8] = b"h3";

const MLKEM768_ENCAP_KEY_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

fn with_groups(
    base: CryptoProvider,
    groups: &[&'static dyn SupportedKxGroup],
) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..base
    })
}

fn server_config(provider: Arc<CryptoProvider>) -> ServerConfig {
    let chain = vec![CertificateDer::from(LEAF_DER.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()));
    warrenguard_tls::build_server_rustls_config_x509(chain, key, provider, &[ALPN_H3])
        .expect("build x509 server config")
}

fn client_config(provider: Arc<CryptoProvider>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(CA_DER.to_vec()))
        .expect("add test CA");
    warrenguard_tls::build_client_rustls_config_webpki(roots, provider, &[ALPN_H3])
        .expect("build webpki client config")
}

/// Runs a full TLS 1.3 handshake in memory and returns the group both sides
/// negotiated, after checking they agree. Completing the handshake proves both
/// sides derived the same secret: each verifies the other's Finished MAC.
fn negotiated_group(
    server_cfg: ServerConfig,
    client_cfg: ClientConfig,
) -> Result<NamedGroup, rustls::Error> {
    let mut server = ServerConnection::new(Arc::new(server_cfg)).expect("server conn");
    let name = ServerName::try_from(COVER_NAME).expect("server name");
    let mut client = ClientConnection::new(Arc::new(client_cfg), name).expect("client conn");

    for _ in 0..16 {
        let mut c2s = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut c2s).expect("client write_tls");
        }
        let mut s = &c2s[..];
        while !s.is_empty() {
            server.read_tls(&mut s).expect("server read_tls");
        }
        server.process_new_packets()?;

        let mut s2c = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut s2c).expect("server write_tls");
        }
        let mut c = &s2c[..];
        while !c.is_empty() {
            client.read_tls(&mut c).expect("client read_tls");
        }
        client.process_new_packets()?;

        if !client.is_handshaking() && !server.is_handshaking() {
            let on_client = client
                .negotiated_key_exchange_group()
                .expect("client knows the group")
                .name();
            let on_server = server
                .negotiated_key_exchange_group()
                .expect("server knows the group")
                .name();
            assert_eq!(on_client, on_server, "both sides must agree on the group");
            return Ok(on_client);
        }
    }
    panic!("handshake did not complete within 16 flights");
}

#[test]
fn exit_server_provider_pins_its_kx_groups() {
    let names: Vec<NamedGroup> = warrenguard_tls::exit_server_crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        names,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ],
        "the exit accepts the hybrid and keeps the three classical groups the ring default had"
    );
}

#[test]
fn default_crypto_provider_still_offers_only_the_classical_groups() {
    // A client offering the hybrid sends a 1216-byte key share, which changes
    // its ClientHello size and JA4 inputs; clients stay classical until that
    // is changed on purpose. rustls 0.23.48 also reorders this ring default
    // (secp384r1 first): if this goes red on a bump, pin the list in
    // `default_crypto_provider` and re-run ja4_fingerprint.rs, do not just
    // update the expected value.
    let names: Vec<NamedGroup> = warrenguard_tls::default_crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        names,
        [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
}

#[test]
fn hybrid_group_interoperates_with_the_aws_lc_rs_provider() {
    // Our group as SERVER, aws-lc-rs as client offering only the hybrid.
    let group = negotiated_group(
        server_config(warrenguard_tls::exit_server_crypto_provider()),
        client_config(with_groups(
            aws_lc_rs::default_provider(),
            &[aws_lc_rs::kx_group::X25519MLKEM768],
        )),
    )
    .expect("aws-lc-rs client completes against the exit provider");
    assert_eq!(group, NamedGroup::X25519MLKEM768);

    // Our group as CLIENT, aws-lc-rs as server accepting only the hybrid.
    let group = negotiated_group(
        server_config(with_groups(
            aws_lc_rs::default_provider(),
            &[aws_lc_rs::kx_group::X25519MLKEM768],
        )),
        client_config(with_groups(ring::default_provider(), &[X25519MLKEM768])),
    )
    .expect("our hybrid client completes against an aws-lc-rs server");
    assert_eq!(group, NamedGroup::X25519MLKEM768);
}

#[test]
fn server_prefers_hybrid_when_offered_and_falls_back_to_x25519() {
    // A browser-shaped offer: hybrid first, X25519 second, both key shares.
    let group = negotiated_group(
        server_config(warrenguard_tls::exit_server_crypto_provider()),
        client_config(with_groups(
            aws_lc_rs::default_provider(),
            &[
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
            ],
        )),
    )
    .expect("handshake completes");
    assert_eq!(group, NamedGroup::X25519MLKEM768);

    // Today's Warren native client (ring default, classical only).
    let group = negotiated_group(
        server_config(warrenguard_tls::exit_server_crypto_provider()),
        client_config(warrenguard_tls::default_crypto_provider()),
    )
    .expect("handshake completes");
    assert_eq!(group, NamedGroup::X25519);
}

#[test]
fn client_order_decides_when_the_client_lists_x25519_before_the_hybrid() {
    // rustls 0.23 selects the first group of the CLIENT's list that the server
    // supports, so a client that ranks X25519 first gets X25519. Pinned so a
    // rustls change to server-side preference is noticed and documented.
    let group = negotiated_group(
        server_config(warrenguard_tls::exit_server_crypto_provider()),
        client_config(with_groups(
            aws_lc_rs::default_provider(),
            &[
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::X25519MLKEM768,
            ],
        )),
    )
    .expect("handshake completes");
    assert_eq!(group, NamedGroup::X25519);
}

#[test]
fn shared_secret_order_is_mlkem_then_x25519() {
    // Server side: the client share is assembled by hand from the aws-lc-rs
    // components, encapsulation key first.
    let mlkem = aws_lc_rs::kx_group::MLKEM768
        .start()
        .expect("aws ML-KEM start");
    let x25519 = aws_lc_rs::kx_group::X25519
        .start()
        .expect("aws X25519 start");
    let client_share = [mlkem.pub_key(), x25519.pub_key()].concat();

    let completed = X25519MLKEM768
        .start_and_complete(&client_share)
        .expect("server completes");
    assert_eq!(completed.group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        completed.pub_key.len(),
        MLKEM768_CIPHERTEXT_LEN + X25519_LEN
    );
    let (ciphertext, server_x25519) = completed.pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);
    let mlkem_ss = mlkem.complete(ciphertext).expect("aws ML-KEM decapsulates");
    let x25519_ss = x25519.complete(server_x25519).expect("aws X25519 agrees");
    assert_eq!(
        completed.secret.secret_bytes(),
        [mlkem_ss.secret_bytes(), x25519_ss.secret_bytes()].concat(),
        "server secret must be ML-KEM ss || X25519 ss"
    );

    // Client side: the aws-lc-rs components answer our client share.
    let ours = X25519MLKEM768.start().expect("client start");
    let (encap_key, client_x25519) = ours.pub_key().split_at(MLKEM768_ENCAP_KEY_LEN);
    let mlkem = aws_lc_rs::kx_group::MLKEM768
        .start_and_complete(encap_key)
        .expect("aws ML-KEM encapsulates to our key");
    let x25519 = aws_lc_rs::kx_group::X25519
        .start_and_complete(client_x25519)
        .expect("aws X25519 agrees with our share");
    let server_share = [mlkem.pub_key.as_slice(), x25519.pub_key.as_slice()].concat();
    let secret = ours.complete(&server_share).expect("client completes");
    assert_eq!(
        secret.secret_bytes(),
        [mlkem.secret.secret_bytes(), x25519.secret.secret_bytes()].concat(),
        "client secret must be ML-KEM ss || X25519 ss"
    );
}

#[test]
fn hybrid_component_completes_against_a_classical_x25519_server() {
    let ours = X25519MLKEM768.start().expect("client start");
    let (group, classical_share) = ours.hybrid_component().expect("offers a classical part");
    assert_eq!(group, NamedGroup::X25519);
    assert_eq!(classical_share, &ours.pub_key()[MLKEM768_ENCAP_KEY_LEN..]);

    let server = ring::kx_group::X25519
        .start_and_complete(classical_share)
        .expect("ring X25519 agrees");
    let secret = ours
        .complete_hybrid_component(&server.pub_key)
        .expect("classical part completes");
    assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
}

fn is_invalid_key_share(err: &rustls::Error) -> bool {
    *err == rustls::Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

#[test]
fn server_rejects_malformed_client_shares() {
    let mlkem = aws_lc_rs::kx_group::MLKEM768
        .start()
        .expect("aws ML-KEM start");
    let x25519 = aws_lc_rs::kx_group::X25519
        .start()
        .expect("aws X25519 start");
    let valid = [mlkem.pub_key(), x25519.pub_key()].concat();

    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("X25519 share alone", x25519.pub_key().to_vec()),
        ("one byte short", valid[..valid.len() - 1].to_vec()),
        ("one byte long", [valid.as_slice(), &[0]].concat()),
    ];
    // FIPS 203 section 7.2 modulus check: coefficient 0 set to 0xFFF >= q.
    let mut unreduced = valid.clone();
    unreduced[0] = 0xFF;
    unreduced[1] |= 0x0F;
    cases.push(("unreduced ML-KEM coefficient", unreduced));
    // The all-zero u-coordinate is a low-order point: the X25519 secret is 0.
    let mut low_order = valid.clone();
    low_order[MLKEM768_ENCAP_KEY_LEN..].fill(0);
    cases.push(("low-order X25519 point", low_order));

    for (what, share) in cases {
        match X25519MLKEM768.start_and_complete(&share) {
            Err(err) => assert!(
                is_invalid_key_share(&err),
                "{what}: unexpected error {err:?}"
            ),
            Ok(_) => panic!("{what}: a malformed client share must be refused"),
        }
    }
}

#[test]
fn client_rejects_malformed_server_shares() {
    let valid_len = MLKEM768_CIPHERTEXT_LEN + X25519_LEN;
    let mut low_order = vec![0x5a; valid_len];
    low_order[MLKEM768_CIPHERTEXT_LEN..].fill(0);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("X25519 share alone", vec![9; X25519_LEN]),
        ("one byte short", vec![9; valid_len - 1]),
        ("one byte long", vec![9; valid_len + 1]),
        (
            "client-sized share",
            vec![9; MLKEM768_ENCAP_KEY_LEN + X25519_LEN],
        ),
        ("low-order X25519 point", low_order),
    ];
    for (what, share) in cases {
        let ours = X25519MLKEM768.start().expect("client start");
        match ours.complete(&share) {
            Err(err) => assert!(
                is_invalid_key_share(&err),
                "{what}: unexpected error {err:?}"
            ),
            Ok(_) => panic!("{what}: a malformed server share must be refused"),
        }
    }
}

#[test]
fn hybrid_component_rejects_a_low_order_classical_share() {
    let ours = X25519MLKEM768.start().expect("client start");
    let err = ours
        .complete_hybrid_component(&[0u8; X25519_LEN])
        .err()
        .expect("a low-order classical share must be refused");
    assert!(is_invalid_key_share(&err), "unexpected error {err:?}");
}

#[test]
fn a_tampered_server_ciphertext_yields_a_different_secret_without_an_error() {
    // ML-KEM decapsulation never errors (implicit rejection): a flipped
    // ciphertext yields a different secret, so the key schedule diverges and
    // the Finished check fails. The secret must differ from the honest one.
    let ours = X25519MLKEM768.start().expect("client start");
    let (encap_key, client_x25519) = ours.pub_key().split_at(MLKEM768_ENCAP_KEY_LEN);
    let mlkem = aws_lc_rs::kx_group::MLKEM768
        .start_and_complete(encap_key)
        .expect("aws encapsulates");
    let x25519 = aws_lc_rs::kx_group::X25519
        .start_and_complete(client_x25519)
        .expect("aws X25519");
    let mut server_share = [mlkem.pub_key.as_slice(), x25519.pub_key.as_slice()].concat();
    server_share[0] ^= 1;
    let secret = ours
        .complete(&server_share)
        .expect("decapsulation does not error");
    assert_ne!(
        &secret.secret_bytes()[..32],
        mlkem.secret.secret_bytes(),
        "implicit rejection must not reproduce the honest ML-KEM secret"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_handshake_offering_only_the_hybrid_completes_against_the_exit_provider() {
    use std::net::{Ipv4Addr, SocketAddr};

    let chain = vec![CertificateDer::from(LEAF_DER.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()));
    let server_cfg = warrenguard_tls::make_server_config_x509(
        chain,
        key,
        warrenguard_tls::exit_server_crypto_provider(),
        &[ALPN_H3],
    )
    .expect("quic server config");
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(CA_DER.to_vec()))
        .expect("add test CA");
    // A client that offers nothing but the hybrid: the handshake can only
    // complete if the exit accepts it. The 1216-byte share pushes the
    // ClientHello past one Initial datagram, as a browser's does.
    let client_cfg = warrenguard_tls::make_client_config_webpki(
        roots,
        with_groups(
            aws_lc_rs::default_provider(),
            &[aws_lc_rs::kx_group::X25519MLKEM768],
        ),
        &[ALPN_H3],
    )
    .expect("quic client config");

    let loopback: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    let server = quinn::Endpoint::server(server_cfg, loopback).expect("server bind");
    let server_addr = server.local_addr().expect("server addr");
    let client = quinn::Endpoint::client(loopback).expect("client bind");

    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("server gets Incoming");
        let conn = incoming.await.expect("server handshake completes");
        (server, conn)
    });
    let client_conn = client
        .connect_with(client_cfg, server_addr, COVER_NAME)
        .expect("connect_with")
        .await
        .expect("client handshake completes with only the hybrid offered");
    let (server, server_conn) = server_task.await.expect("server task");

    client_conn.close(0u32.into(), b"bye");
    server_conn.close(0u32.into(), b"bye");
    client.wait_idle().await;
    server.wait_idle().await;
}

/// Live: an independent TLS stack accepts our client share and we accept its
/// server share. The default host is the Warren beta API (Caddy, Go
/// `crypto/tls`); `WARRENGUARD_PQ_TLS_LIVE_HOST` names another HTTPS host on
/// port 443 that accepts `X25519MLKEM768`. Run by hand:
/// `cargo test -p warrenguard-tls --test hybrid_kx_group -- --ignored`.
#[test]
#[ignore = "live network: TLS handshake with a public host on port 443"]
fn live_host_negotiates_the_hybrid_with_a_hybrid_only_client() {
    use std::io::Write;
    use std::net::TcpStream;

    let host = std::env::var("WARRENGUARD_PQ_TLS_LIVE_HOST")
        .unwrap_or_else(|_| "api.beta.warrenbrowse.com".to_owned());
    let host = host.as_str();
    let cfg = warrenguard_tls::build_client_rustls_config_webpki(
        warrenguard_tls::mozilla_root_store(),
        with_groups(ring::default_provider(), &[X25519MLKEM768]),
        &[b"http/1.1"],
    )
    .expect("client config");
    let mut conn = ClientConnection::new(
        Arc::new(cfg),
        ServerName::try_from(host.to_owned()).expect("server name"),
    )
    .expect("client conn");
    let mut sock = TcpStream::connect((host, 443)).expect("tcp connect");
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)
            .expect("handshake with the live host");
    }
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();
}
