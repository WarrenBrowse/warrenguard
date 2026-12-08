//! The two HTTPS client builders, one per kind of server.
//!
//! [`warrenguard_tls::https_client_config`] is for a server Warren runs (the
//! API edges): the hybrid, then one classical group.
//! [`warrenguard_tls::third_party_https_client_config`] is for a server a third
//! party runs: the hybrid first, then the common classical groups, so a server
//! limited to the NIST curves still answers.
//!
//! The servers here are rustls on the aws-lc-rs provider, an implementation of
//! the hybrid independent of the engine's pure-Rust group. The "Caddy
//! equivalent" accepts the set the Warren edges are configured with
//! (`curves x25519mlkem768 x25519 secp384r1 secp256r1`). Caddy is a Go server
//! that picks the hybrid whenever the client lists it; a rustls server follows
//! the client's order instead, which gives the same group for a client that
//! lists the hybrid first. Handshakes run in memory, with no socket.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConnection};

const CA_DER: &[u8] = include_bytes!("fixtures/ca.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_KEY_DER: &[u8] = include_bytes!("fixtures/leaf_key.der");
const SERVER_NAME: &str = "cover.example.com";

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(CA_DER.to_vec()))
        .expect("add test CA");
    roots
}

/// A TLS server on the aws-lc-rs provider accepting exactly `groups`, with
/// TLS 1.2 and 1.3, as a third party's server may.
fn server(groups: &[&'static dyn SupportedKxGroup]) -> rustls::ServerConfig {
    let provider = Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..aws_lc_rs::default_provider()
    });
    let chain = vec![CertificateDer::from(LEAF_DER.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()));
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::ALL_VERSIONS)
        .expect("server versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server cert");
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg
}

/// The Warren edges' set, `curves x25519mlkem768 x25519 secp384r1 secp256r1`.
fn caddy_equivalent() -> rustls::ServerConfig {
    server(&[
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP384R1,
        aws_lc_rs::kx_group::SECP256R1,
    ])
}

/// A server limited to the NIST curves, as some third parties' servers are.
fn nist_only() -> rustls::ServerConfig {
    server(&[
        aws_lc_rs::kx_group::SECP384R1,
        aws_lc_rs::kx_group::SECP256R1,
    ])
}

/// Runs a full handshake in memory and returns the group the client settled
/// on and the kind of handshake, after checking the server agrees on both.
fn handshake(
    server_cfg: &Arc<rustls::ServerConfig>,
    client_cfg: &Arc<ClientConfig>,
) -> Result<(NamedGroup, rustls::HandshakeKind), rustls::Error> {
    let mut server = ServerConnection::new(Arc::clone(server_cfg)).expect("server conn");
    let mut client = ClientConnection::new(
        Arc::clone(client_cfg),
        ServerName::try_from(SERVER_NAME).expect("server name"),
    )
    .expect("client conn");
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
        let mut s = &s2c[..];
        while !s.is_empty() {
            client.read_tls(&mut s).expect("client read_tls");
        }
        client.process_new_packets()?;

        if !client.is_handshaking() && !server.is_handshaking() {
            let on_client = client
                .negotiated_key_exchange_group()
                .expect("client group")
                .name();
            let on_server = server
                .negotiated_key_exchange_group()
                .expect("server group")
                .name();
            assert_eq!(on_client, on_server, "both sides must agree on the group");
            let kind = client.handshake_kind().expect("client handshake kind");
            assert_eq!(Some(kind), server.handshake_kind());
            return Ok((on_client, kind));
        }
    }
    panic!("handshake did not complete within 16 flights");
}

/// The group of one handshake between fresh configs.
fn group(
    server_cfg: rustls::ServerConfig,
    client_cfg: ClientConfig,
) -> Result<NamedGroup, rustls::Error> {
    handshake(&Arc::new(server_cfg), &Arc::new(client_cfg)).map(|(group, _)| group)
}

fn names(cfg: &ClientConfig) -> Vec<NamedGroup> {
    cfg.crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect()
}

#[test]
fn https_builder_offers_the_short_list() {
    let cfg = warrenguard_tls::https_client_config(roots(), &[b"http/1.1"]).expect("builds");
    assert_eq!(
        names(&cfg),
        [NamedGroup::X25519MLKEM768, NamedGroup::X25519],
        "a client of a server Warren runs offers the hybrid and one classical group"
    );
    assert_eq!(cfg.alpn_protocols, [b"http/1.1".to_vec()]);
}

#[test]
fn https_builder_never_resumes_a_session() {
    // A resumed session would let the server link a client's connections
    // across time and across the addresses it came from.
    let server_cfg = Arc::new(caddy_equivalent());
    let client_cfg =
        Arc::new(warrenguard_tls::https_client_config(roots(), &[b"http/1.1"]).expect("builds"));
    for attempt in ["first", "second"] {
        let (_, kind) = handshake(&server_cfg, &client_cfg).expect("handshake completes");
        assert_eq!(kind, rustls::HandshakeKind::Full, "{attempt} handshake");
    }
}

#[test]
fn https_builder_negotiates_hybrid_against_a_local_caddy_equivalent() {
    let cfg = warrenguard_tls::https_client_config(roots(), &[b"h2", b"http/1.1"]).expect("builds");
    assert_eq!(
        group(caddy_equivalent(), cfg),
        Ok(NamedGroup::X25519MLKEM768)
    );
}

#[test]
fn third_party_builder_offers_the_hybrid_then_the_common_classical_groups() {
    let cfg =
        warrenguard_tls::third_party_https_client_config(roots(), &[b"http/1.1"]).expect("builds");
    assert_eq!(
        names(&cfg),
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp384r1,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
        ]
    );
    assert_eq!(
        group(caddy_equivalent(), cfg),
        Ok(NamedGroup::X25519MLKEM768),
        "a third party that accepts the hybrid gets it"
    );
}

#[test]
fn a_third_party_client_reaches_a_server_limited_to_the_nist_curves() {
    let cfg =
        warrenguard_tls::third_party_https_client_config(roots(), &[b"http/1.1"]).expect("builds");
    assert_eq!(
        group(nist_only(), cfg),
        Ok(NamedGroup::secp384r1),
        "the 384-bit curve leads the classical groups"
    );
}

#[test]
fn a_warren_https_client_does_not_reach_a_server_limited_to_the_nist_curves() {
    // The short list is for servers Warren runs, which accept the hybrid; it is
    // never handed to a client of a third party's server.
    let cfg = warrenguard_tls::https_client_config(roots(), &[b"http/1.1"]).expect("builds");
    assert!(group(nist_only(), cfg).is_err());
}
