//! The in-band node proof `/v2` over live QUIC connections on loopback
//! (plan Lot 7, rules R16 and R17): the TLS key a client pins authenticates
//! nothing on its own, and a proof binds one connection only.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use ed25519_dalek::SigningKey as TlsKey;
use warrenguard_config::ALPN_H3;
use warrenguard_suite::signature::{AnchorKey, HolderSeed, KeyClass, KeyPurpose, SigningKey};
use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};
use warrenguard_tls::node_proof::{
    NODE_PROOF_HEDGE_LEN, NodeProofError, node_proof_binding, receive_node_proof, send_node_proof,
    sign_node_proof,
};
use warrenguard_tls::{
    WarrenPubkey, channel_binding, default_crypto_provider, make_client_config, make_server_config,
    name, sign_relay_auth,
};

const WAIT: Duration = Duration::from_millis(400);

fn identity_key() -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([0x5a; 32]),
        KeyClass::new("node").expect("a class"),
        SigAlg::WALLET,
        KeyPurpose::Objects,
    )
    .expect("the node identity key")
}

fn identity(key: &SigningKey) -> Vec<AnchorKey> {
    vec![AnchorKey {
        key: key.public_key().clone(),
        purpose: KeyPurpose::Objects,
    }]
}

fn row() -> PolicyRow {
    PolicyRow::new(
        SigPolicy::Hybrid,
        vec![SigAlg::WALLET],
        vec![SigAlg::WALLET],
        vec![],
    )
    .expect("the node row")
}

/// A server pinned by its Ed25519 TLS key and a client that dials it by that
/// key, as a client dials a node its directory names.
struct Pair {
    server: quinn::Endpoint,
    client: quinn::Endpoint,
    addr: SocketAddr,
    client_cfg: quinn::ClientConfig,
    sni: String,
}

fn pair(tls_key: &TlsKey) -> Pair {
    let provider = default_crypto_provider();
    let server_cfg =
        make_server_config(tls_key, provider.clone(), &[ALPN_H3]).expect("server config");
    let client_cfg = make_client_config(provider, &[ALPN_H3]).expect("client config");
    let loopback: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    let server = quinn::Endpoint::server(server_cfg, loopback).expect("server bind");
    let addr = server.local_addr().expect("server addr");
    let client = quinn::Endpoint::client(loopback).expect("client bind");
    let sni = name::encode(WarrenPubkey::from_bytes(
        *tls_key.verifying_key().as_bytes(),
    ));
    Pair {
        server,
        client,
        addr,
        client_cfg,
        sni,
    }
}

impl Pair {
    /// One connection, both ends.
    async fn connect(&self) -> (quinn::Connection, quinn::Connection) {
        let server = self.server.clone();
        let accept = tokio::spawn(async move {
            server
                .accept()
                .await
                .expect("an incoming connection")
                .await
                .expect("server handshake")
        });
        let client = self
            .client
            .connect_with(self.client_cfg.clone(), self.addr, &self.sni)
            .expect("connect")
            .await
            .expect("the client pins the TLS key and completes the handshake");
        (accept.await.expect("server task"), client)
    }
}

/// Writes raw bytes on a server-initiated stream, as a node (or an attacker
/// holding the TLS key) would.
async fn send_raw(conn: &quinn::Connection, bytes: &[u8]) {
    let (mut send, _recv) = conn.open_bi().await.expect("a stream");
    send.write_all(bytes).await.expect("written");
    send.finish().expect("finished");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_holding_its_key_set_proves_itself_on_its_connection() {
    let tls_key = TlsKey::from_bytes(&[0x21; 32]);
    let key = identity_key();
    let pair = pair(&tls_key);
    let (node, client) = pair.connect().await;
    send_node_proof(&node, &[(&key, [9; NODE_PROOF_HEDGE_LEN])])
        .await
        .expect("the node sends its proof");
    receive_node_proof(&client, &identity(&key), &row(), WAIT)
        .await
        .expect("the proof of the node's own key set verifies");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_serving_v1_clients_too_is_read_past_its_v1_proof() {
    let tls_key = TlsKey::from_bytes(&[0x22; 32]);
    let key = identity_key();
    let pair = pair(&tls_key);
    let (node, client) = pair.connect().await;
    let cb = channel_binding(&node).expect("the v1 binding");
    let mut v1 = vec![1u8];
    v1.extend_from_slice(&sign_relay_auth(&tls_key, &cb));
    send_raw(&node, &v1).await;
    send_node_proof(&node, &[(&key, [9; NODE_PROOF_HEDGE_LEN])])
        .await
        .expect("the node sends its proof");
    receive_node_proof(&client, &identity(&key), &row(), WAIT)
        .await
        .expect("the v2 proof after the v1 one verifies");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_presenting_the_pinned_tls_key_without_the_bound_proof_is_refused() {
    // The handshake succeeds: the server holds the TLS key the client pins.
    // That key carries no trust any more. Neither silence nor a valid v1
    // proof made with that same key stands in for the identity key set.
    let tls_key = TlsKey::from_bytes(&[0x23; 32]);
    let key = identity_key();
    let pair = pair(&tls_key);

    let (_node, client) = pair.connect().await;
    assert!(matches!(
        receive_node_proof(&client, &identity(&key), &row(), WAIT).await,
        Err(NodeProofError::Missing)
    ));

    let (node, client) = pair.connect().await;
    let cb = channel_binding(&node).expect("the v1 binding");
    let mut v1 = vec![1u8];
    v1.extend_from_slice(&sign_relay_auth(&tls_key, &cb));
    send_raw(&node, &v1).await;
    assert!(matches!(
        receive_node_proof(&client, &identity(&key), &row(), WAIT).await,
        Err(NodeProofError::Missing)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proof_replayed_on_another_connection_is_refused() {
    // An attacker holding the TLS key (a cover-domain pool key, a stolen node
    // key) records a node's proof on one connection and plays it on its own.
    let tls_key = TlsKey::from_bytes(&[0x24; 32]);
    let key = identity_key();
    let pair = pair(&tls_key);

    let (first_node, _first_client) = pair.connect().await;
    let recorded = sign_node_proof(
        &[(&key, [9; NODE_PROOF_HEDGE_LEN])],
        &node_proof_binding(&first_node).expect("the first binding"),
    )
    .expect("the node signs");

    let (second_node, second_client) = pair.connect().await;
    send_raw(&second_node, &recorded).await;
    assert!(matches!(
        receive_node_proof(&second_client, &identity(&key), &row(), WAIT).await,
        Err(NodeProofError::Refused(_))
    ));
}
