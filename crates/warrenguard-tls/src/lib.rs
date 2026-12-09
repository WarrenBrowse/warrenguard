//! Warren TLS 1.3 configuration backed by raw Ed25519 public keys.
//!
//! This crate turns a peer's `ed25519_dalek::SigningKey` into the
//! [`quinn::ClientConfig`] and [`quinn::ServerConfig`] consumed by the
//! Warren tunnel layer. The EXIT identity is authenticated via TLS 1.3
//! raw public keys (RFC 7250): there is no PKI, no X.509 chain, and no
//! trust anchor list; the client verifies the exit's pubkey against the
//! SNI it dialed.
//!
//! The CLIENT identity is NOT a TLS concern. Since protocol v5 the exit
//! requests no client certificate (that mutual-auth CertificateRequest
//! was an active-probing tell). The client instead
//! authenticates in-band: it signs the QUIC TLS channel binding (see the
//! [`auth`] module) and carries the proof in-band during the handshake,
//! which the exit verifies before its allowlist gate.
//!
//! Three deliberate properties of this RPK layer:
//!
//! 1. 0-RTT is disabled on both sides. Client uses
//!    [`rustls::client::Resumption::disabled`] so no session ticket
//!    is ever stored; server sets `send_tls13_tickets = 0` so none is
//!    ever emitted. Warren's threat model rejects replay-vulnerable
//!    early data on the exit tunnel.
//! 2. TLS 1.2 is rejected at the rustls feature level and again by
//!    the verifier, removing any chance of downgrade.
//! 3. No retry-token / handshake-HMAC plumbing. That concern belongs
//!    to the `quinn::Endpoint` construction site in the transport
//!    crates, not to the TLS RPK layer.

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use thiserror::Error;

pub use warrenguard_wire::WarrenPubkey;

pub mod auth;
pub mod certs;
pub mod kx;
pub mod name;
#[cfg(feature = "node-proof")]
pub mod node_proof;
pub(crate) mod resolver;
mod verifier;

pub use auth::{channel_binding, sign_relay_auth, verify_relay_auth};
pub use certs::{
    CertLoadError, load_cert_chain_pem, load_private_key_pem, mozilla_root_store,
    root_store_from_der, root_store_from_pem,
};
use resolver::{MultiKeyCertResolver, ResolveRawPublicKeyCert};
use verifier::{PROTOCOL_VERSIONS, ServerCertificateVerifier};

/// Errors raised while building a TLS config for the Warren tunnel.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WarrenTlsError {
    /// The supplied [`rustls::crypto::CryptoProvider`] is missing the
    /// `TLS_AES_128_GCM_SHA256` cipher suite, which QUIC requires for
    /// initial-packet protection.
    #[error("crypto provider lacks the QUIC initial-packet cipher (TLS_AES_128_GCM_SHA256)")]
    NoInitialCipherSuite,
    /// rustls rejected the higher-level configuration.
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    /// The QUIC TLS session could not export the channel-binding keying
    /// material used for in-band client authentication (e.g. the
    /// handshake has not completed). See [`crate::channel_binding`].
    #[error("could not export QUIC TLS channel binding")]
    ChannelBindingUnavailable,
}

impl From<quinn::crypto::rustls::NoInitialCipherSuite> for WarrenTlsError {
    fn from(_: quinn::crypto::rustls::NoInitialCipherSuite) -> Self {
        Self::NoInitialCipherSuite
    }
}

/// Key-exchange groups an engine client offers to a server Warren runs (an
/// exit, a relay, the API edge), in this order: the pure-Rust hybrid
/// [`kx::X25519MLKEM768`], then `X25519`.
///
/// The hybrid comes first, so rustls sends its 1216-byte key share and, beside
/// it, the X25519 half of that same share as a second key share (the shape
/// Chrome sends since version 131). A server that accepts the hybrid takes it
/// in one round trip; a server built before it takes the X25519 share, also in
/// one round trip, at the security of every Warren client before this list. A
/// list is set by who holds the other end: Warren runs these servers, so the
/// list is short. A client of a third party's server takes
/// [`THIRD_PARTY_KX_GROUPS`].
///
/// Pinned rather than read from the provider default: rustls 0.23.48 moves
/// `secp384r1` to the front of the ring list, which would change the key share
/// every client sends without a test noticing.
pub static CLIENT_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] =
    &[kx::X25519MLKEM768, rustls::crypto::ring::kx_group::X25519];

/// Key-exchange groups a Warren client offers to a server a third party runs
/// (a tax authority, a VAT registry, a payment provider): the hybrid first,
/// then `secp384r1`, `X25519` and `secp256r1`, so a server limited to the NIST
/// curves still answers. The 384-bit curve leads the classical groups because a
/// costly classical attack on 256-bit curves spares it.
pub static THIRD_PARTY_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    kx::X25519MLKEM768,
    rustls::crypto::ring::kx_group::SECP384R1,
    rustls::crypto::ring::kx_group::X25519,
    rustls::crypto::ring::kx_group::SECP256R1,
];

/// Returns the ring-backed crypto provider an engine client takes, with the
/// key-exchange list pinned to [`CLIENT_KX_GROUPS`]. Lightweight, no C
/// toolchain: the hybrid group is pure Rust on top of ring.
///
/// A server built with it accepts the hybrid and `X25519` only; a server that
/// must keep every classical group it served before takes
/// [`exit_server_crypto_provider`].
#[must_use]
pub fn default_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: CLIENT_KX_GROUPS.to_vec(),
        ..rustls::crypto::ring::default_provider()
    })
}

/// The weakest key exchange a client accepts on a connection to a server
/// Warren runs, read from the group the handshake settled on.
///
/// A rustls server follows the client's group order, so an exit cannot impose
/// the hybrid: a client that lists it first and reads the negotiated group is
/// the only place the hybrid can be required. Requiring it is a retirement
/// step, switched on per environment once every exit negotiates the hybrid,
/// so the default admits any group.
///
/// A client's floor starts at a compiled value and only ever rises, as the
/// seal floor does (`warrenguard_suite::SealFloor`): [`KxFloor::raise`] for a
/// runtime setting, [`KxFloor::raise_signed`] for the floor a verified signed
/// document names. A value at or below the floor is ignored, so an old signed
/// statement replayed after a raise lowers nothing. The order of the variants
/// is the order of strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[non_exhaustive]
pub enum KxFloor {
    /// Any group the client offered is accepted (the default).
    #[default]
    Classical,
    /// Only the post-quantum hybrid `X25519MLKEM768` is accepted; a
    /// connection that settled on a classical group is closed by the client.
    Hybrid,
}

/// What raising a [`KxFloor`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KxFloorChange {
    /// The floor rose from `from` to `to`.
    Raised {
        /// The floor before.
        from: KxFloor,
        /// The floor now.
        to: KxFloor,
    },
    /// The value was at or below the floor and was ignored.
    Kept,
}

/// A signed document named a key-exchange floor this build does not know.
/// The floor is unchanged: a build that cannot read a stronger floor is an
/// outdated build, never one that falls back to a weaker floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("a signed document names a TLS key exchange floor this build does not know")]
pub struct UnknownKxFloor;

impl KxFloor {
    /// Every floor, weakest first.
    pub const ALL: [Self; 2] = [Self::Classical, Self::Hybrid];

    /// The name a signed document carries for this floor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Hybrid => "hybrid",
        }
    }

    /// The floor a signed document names, matched exactly.
    ///
    /// # Errors
    /// [`UnknownKxFloor`] for any other name.
    pub fn from_name(name: &str) -> Result<Self, UnknownKxFloor> {
        Self::ALL
            .into_iter()
            .find(|floor| floor.name() == name)
            .ok_or(UnknownKxFloor)
    }

    /// Raise the floor to `to`, from a runtime setting; a value at or below
    /// the floor is ignored.
    pub fn raise(&mut self, to: Self) -> KxFloorChange {
        if to <= *self {
            return KxFloorChange::Kept;
        }
        let from = core::mem::replace(self, to);
        KxFloorChange::Raised { from, to }
    }

    /// Raise the floor to the one a verified signed document names; a floor
    /// at or below the current one is ignored.
    ///
    /// # Errors
    /// [`UnknownKxFloor`] for a name this build does not know; the floor is
    /// unchanged.
    pub fn raise_signed(&mut self, name: &str) -> Result<KxFloorChange, UnknownKxFloor> {
        Ok(self.raise(Self::from_name(name)?))
    }
    /// Whether a connection that negotiated `group` meets this floor. `None`
    /// (no key exchange completed, which never holds on an established TLS
    /// 1.3 connection) meets only the classical floor.
    #[must_use]
    pub fn admits(self, group: Option<rustls::NamedGroup>) -> bool {
        match self {
            Self::Classical => true,
            Self::Hybrid => group == Some(rustls::NamedGroup::X25519MLKEM768),
        }
    }
}

/// The error of [`enforce_kx_floor`]: the connection settled on a key exchange
/// below the client's floor and was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the peer negotiated a TLS key exchange below the client's floor")]
pub struct KxBelowFloor;

/// Closes `conn` when the group its handshake negotiated is below `floor`, so
/// nothing is sent over it. For a client that dials QUIC itself; the engine's
/// supervisor applies it to every dial (`SupervisorConfig::min_tls_kx`).
///
/// # Errors
/// [`KxBelowFloor`] when the connection was closed for that reason.
pub fn enforce_kx_floor(conn: &quinn::Connection, floor: KxFloor) -> Result<(), KxBelowFloor> {
    if floor.admits(negotiated_kx_group(conn)) {
        return Ok(());
    }
    conn.close(quinn::VarInt::from_u32(0), b"");
    Err(KxBelowFloor)
}

/// The key-exchange group an established QUIC connection settled on, or `None`
/// while its handshake has not completed one.
#[must_use]
pub fn negotiated_kx_group(conn: &quinn::Connection) -> Option<rustls::NamedGroup> {
    conn.handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .negotiated_key_exchange_group
}

/// The rustls config of an HTTPS client of a server Warren runs (the API and
/// its fallback hosts): WebPKI verification against `roots`, TLS 1.3,
/// [`CLIENT_KX_GROUPS`], no session resumption, and `alpns` in order.
///
/// Resumption is refused because a session ticket lets a server link a
/// client's connections across time and across the addresses it came from;
/// the engine's tunnel clients refuse it for the same reason. SNI stays on;
/// a caller that dials a host without it sets `enable_sni` on the result.
///
/// # Errors
/// [`WarrenTlsError::Rustls`] on any rustls config failure.
pub fn https_client_config(
    roots: rustls::RootCertStore,
    alpns: &[&[u8]],
) -> Result<rustls::ClientConfig, WarrenTlsError> {
    build_client_rustls_config_webpki(roots, default_crypto_provider(), alpns)
}

/// The rustls config of an HTTPS client of a server a third party runs:
/// WebPKI verification against `roots`, the protocol versions the rustls
/// build supports (TLS 1.2 included where its `tls12` feature is on, since
/// such a server may offer nothing newer), [`THIRD_PARTY_KX_GROUPS`], and
/// `alpns` in order. Session resumption stays at the rustls default: the
/// caller is a backend, not a client whose connections must not be linked.
///
/// # Errors
/// [`WarrenTlsError::Rustls`] on any rustls config failure.
pub fn third_party_https_client_config(
    roots: rustls::RootCertStore,
    alpns: &[&[u8]],
) -> Result<rustls::ClientConfig, WarrenTlsError> {
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: THIRD_PARTY_KX_GROUPS.to_vec(),
        ..rustls::crypto::ring::default_provider()
    });
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    Ok(crypto)
}

/// Key-exchange groups an exit accepts, in this order: the pure-Rust hybrid
/// [`kx::X25519MLKEM768`], then the three classical groups of the rustls 0.23.46
/// ring default (`X25519`, `secp256r1`, `secp384r1`).
///
/// Pinned rather than read from the provider default: rustls 0.23.48 moves
/// `secp384r1` to the front of the ring list, and a bump must not be able to
/// change what an exit accepts without a test noticing.
pub static EXIT_SERVER_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    kx::X25519MLKEM768,
    rustls::crypto::ring::kx_group::X25519,
    rustls::crypto::ring::kx_group::SECP256R1,
    rustls::crypto::ring::kx_group::SECP384R1,
];

/// The crypto provider an exit's TLS **servers** take (QUIC and the TCP
/// carrier alike): the ring provider with [`EXIT_SERVER_KX_GROUPS`], so the
/// exit accepts the post-quantum hybrid `X25519MLKEM768` (RFC 10024) from any
/// client that offers it and still serves every classical client.
///
/// rustls 0.23 picks the first group in the CLIENT's `supported_groups` list
/// that the server supports, and only sends a HelloRetryRequest when the client
/// sent no key share for that group. Browsers (Chrome since 131, Firefox) list
/// the hybrid first with a key share, so they get it in one round trip; a
/// client listing `X25519` first gets `X25519`.
///
/// Server side only: a server keeps every group it accepted before the hybrid,
/// because removing one refuses the clients that list it alone. Clients take
/// [`default_crypto_provider`], whose list is shorter. No C toolchain: the
/// hybrid is pure Rust on top of ring.
#[must_use]
pub fn exit_server_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: EXIT_SERVER_KX_GROUPS.to_vec(),
        ..rustls::crypto::ring::default_provider()
    })
}

/// Post-quantum crypto provider (feature `pq`): aws-lc-rs backed, with the
/// same key-exchange list as [`default_crypto_provider`], `X25519MLKEM768`
/// then `X25519`, taken from aws-lc-rs. It stays as the independent oracle of
/// the pure-Rust hybrid group and as a drop-in for a target that already
/// builds aws-lc-rs; both providers produce the same ClientHello groups and key
/// shares. aws-lc-rs pulls a C toolchain build dependency, so it lives behind
/// `pq`.
#[cfg(feature = "pq")]
#[must_use]
pub fn pq_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs;
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
        ],
        ..aws_lc_rs::default_provider()
    })
}

/// Builds the [`quinn::ClientConfig`] a Warren client uses to dial an
/// exit.
///
/// The client is anonymous at the TLS layer: it presents no client
/// certificate (since protocol v5 the exit requests none, and the client
/// proves its identity in-band via the [`auth`] module). The exit's
/// pubkey is still verified against the SNI by the
/// embedded [`ServerCertificateVerifier`]. `alpns` is the **ordered** list
/// of ALPN protocols the client offers in its ClientHello, most preferred
/// first; the server picks the first entry of its own list that also
/// appears here. An obfuscation-baseline client offers
/// `&[warrenguard_config::ALPN_H3]` to mimic IETF HTTP/3 on the wire.
///
/// 0-RTT is explicitly off: `enable_early_data` stays at rustls's
/// default `false` and `resumption` is set to
/// [`rustls::client::Resumption::disabled`] to suppress all session
/// ticket caching.
///
/// # Errors
/// - [`WarrenTlsError::NoInitialCipherSuite`] if `crypto_provider`
///   lacks `TLS_AES_128_GCM_SHA256`.
/// - [`WarrenTlsError::Rustls`] on any other rustls config failure.
pub fn make_client_config(
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<quinn::ClientConfig, WarrenTlsError> {
    let server_verifier = Arc::new(ServerCertificateVerifier);

    let mut crypto = rustls::ClientConfig::builder_with_provider(crypto_provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)?
        .dangerous()
        .with_custom_certificate_verifier(server_verifier)
        .with_no_client_auth();

    crypto.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    crypto.resumption = rustls::client::Resumption::disabled();
    crypto.enable_early_data = false;

    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}

/// Builds the [`quinn::ServerConfig`] a Warren exit serves to clients.
/// Same RPK and TLS 1.3 shape as the client side.
///
/// `alpns` is the **ordered** list of ALPN protocols the exit
/// advertises in its rustls `alpn_protocols`. rustls picks the first
/// entry of this list that also appears in the client's offer, so
/// the order encodes the exit's preference. A Warren exit passes
/// `&[ALPN_H3]` (only `h3`), so its ALPN is indistinguishable from a
/// public HTTP/3 server; it never advertises a Warren-specific protocol
/// id, which an active probe would fingerprint.
///
/// 0-RTT is explicitly off: `max_early_data_size` stays at rustls's
/// default `0` and `send_tls13_tickets` is forced to `0` so no
/// NewSessionTicket is ever sent to a client. Without a ticket no
/// resumption is possible, and without resumption no 0-RTT is
/// possible.
///
/// # Errors
/// Same shape as [`make_client_config`].
pub fn make_server_config(
    secret: &SigningKey,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<quinn::ServerConfig, WarrenTlsError> {
    let cert_resolver = Arc::new(ResolveRawPublicKeyCert::new(secret));

    // No client certificate is requested. Demanding mutual TLS auth was an
    // active-probing tell (no public HTTP/3 server sends a
    // CertificateRequest); since protocol v5 the client authenticates
    // in-band during the handshake instead.
    let mut crypto = rustls::ServerConfig::builder_with_provider(crypto_provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)?
        .with_no_client_auth()
        .with_cert_resolver(cert_resolver);

    crypto.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    crypto.send_tls13_tickets = 0;
    debug_assert_eq!(
        crypto.max_early_data_size, 0,
        "rustls ServerConfig default for max_early_data_size must remain 0"
    );

    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    // Disable QUIC active path
    // migration. Warren is single-path in v1, and migration:true (the
    // Quinn default) lets an attacker who observes the 4-tuple send a
    // probe from a different IP and trigger PATH_CHALLENGE round-trips
    // that aid timing correlation against the user's outbound IP.
    server_cfg.migration(false);
    Ok(server_cfg)
}

/// Like [`make_server_config`] but supports key rotation overlap.
///
/// During the overlap window, the exit accepts TLS handshakes from
/// clients that pin EITHER the current key OR any of the previous
/// keys. The resolver inspects the client's SNI (which encodes the
/// expected pubkey) and selects the matching `CertifiedKey`.
///
/// # Errors
/// Same shape as [`make_server_config`].
pub fn make_server_config_with_rotation(
    current: &SigningKey,
    previous: &[SigningKey],
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<quinn::ServerConfig, WarrenTlsError> {
    let cert_resolver = Arc::new(MultiKeyCertResolver::new(current, previous));

    // No client cert requested (in-band auth since v5); see
    // make_server_config.
    let mut crypto = rustls::ServerConfig::builder_with_provider(crypto_provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)?
        .with_no_client_auth()
        .with_cert_resolver(cert_resolver);

    crypto.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    crypto.send_tls13_tickets = 0;
    debug_assert_eq!(
        crypto.max_early_data_size, 0,
        "rustls ServerConfig default for max_early_data_size must remain 0"
    );

    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    server_cfg.migration(false);
    Ok(server_cfg)
}

/// Builds the rustls **server** config a v6 exit serves: a real X.509
/// certificate chain (v6 X.509 exit mode), so the TLS handshake looks like an
/// ordinary HTTPS/h3 endpoint instead of presenting an RFC 7250 raw public
/// key (the browser-anomalous ClientHello tell). A cover-domain peer's
/// Warren Ed25519 identity is not in TLS; the entry relay proves it in-band
/// via [`auth::sign_relay_auth`].
///
/// `cert_chain` is the leaf-first DER chain (leaf wildcard cert issued for
/// the cover domain, then any intermediates); `key` is its private key
/// (typically ECDSA P-256, as issued by an ACME CA). Returns the rustls
/// config; the QUIC wrapper is applied at the v6 cutover. TLS 1.3 only,
/// no session tickets (0-RTT off), same as [`make_server_config`].
///
/// # Errors
/// [`WarrenTlsError::Rustls`] on a cert/key mismatch or any rustls config
/// failure.
pub fn build_server_rustls_config_x509(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<rustls::ServerConfig, WarrenTlsError> {
    let mut crypto = rustls::ServerConfig::builder_with_provider(crypto_provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    crypto.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    crypto.send_tls13_tickets = 0;
    Ok(crypto)
}

/// Builds the rustls **client** config a v6 client uses: standard WebPKI
/// verification of the exit's real X.509 chain against `roots` (Mozilla
/// roots in prod; a test CA in tests), exactly like a browser. This
/// replaces the custom RPK verifier (which decoded the exit pubkey from the
/// SNI). A cover-domain peer's Warren identity is checked SEPARATELY,
/// in-band: the entry relay via [`auth::verify_relay_auth`] against the
/// pubkey the client expects from the signed directory.
///
/// Going pure X.509 (the client no longer offers
/// `server_certificate_type=RawPublicKey`) sidesteps the mixed cert-type
/// rustls bug (rustls#2257) and removes the passive RPK ClientHello tell.
/// TLS 1.3 only, resumption + 0-RTT disabled, same as [`make_client_config`].
///
/// # Errors
/// [`WarrenTlsError::Rustls`] on any rustls config failure.
pub fn build_client_rustls_config_webpki(
    roots: rustls::RootCertStore,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<rustls::ClientConfig, WarrenTlsError> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(crypto_provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    crypto.resumption = rustls::client::Resumption::disabled();
    crypto.enable_early_data = false;
    Ok(crypto)
}

/// QUIC-wrapped [`build_server_rustls_config_x509`]: the [`quinn::ServerConfig`]
/// a v6 exit serves. Path migration is disabled, same as [`make_server_config`].
///
/// # Errors
/// Same shape as [`make_server_config`], plus a cert/key mismatch.
pub fn make_server_config_x509(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<quinn::ServerConfig, WarrenTlsError> {
    let crypto = build_server_rustls_config_x509(cert_chain, key, crypto_provider, alpns)?;
    quic_server_config(crypto)
}

/// Builds the rustls **server** config a v6 exit serves when it presents more
/// than one cover-domain certificate, routing by SNI. `default_chain` /
/// `default_key` is the certificate served for an unrecognized or absent SNI
/// (so a probe always gets a real cert); each `(domain, chain, key)` in
/// `by_sni` is served when the ClientHello SNI equals `domain`. This is the
/// mechanism behind cover-domain rotation: an exit can serve the old and the
/// new cover domain at once during a migration. TLS 1.3 only, no tickets,
/// same as [`build_server_rustls_config_x509`].
///
/// # Errors
/// [`WarrenTlsError::Rustls`] if any private key fails to load or any rustls
/// config step fails.
pub fn build_server_rustls_config_x509_sni(
    default_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    default_key: rustls::pki_types::PrivateKeyDer<'static>,
    by_sni: Vec<(
        String,
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<rustls::ServerConfig, WarrenTlsError> {
    let default_ck = Arc::new(resolver::build_x509_certified_key(
        default_chain,
        default_key,
        &crypto_provider,
    )?);
    let mut by_name = std::collections::HashMap::with_capacity(by_sni.len());
    for (domain, chain, key) in by_sni {
        let ck = resolver::build_x509_certified_key(chain, key, &crypto_provider)?;
        // Normalize to match how rustls presents the ClientHello SNI to the
        // resolver: lowercased, trailing dot trimmed. DNS names are
        // case-insensitive, so a mixed-case or fully-qualified (trailing-dot)
        // registration must still match the dialed name instead of silently
        // falling through to the default cert.
        let key_name = domain.trim_end_matches('.').to_ascii_lowercase();
        by_name.insert(key_name, Arc::new(ck));
    }
    let cert_resolver = Arc::new(resolver::SniX509CertResolver::new(default_ck, by_name));
    let mut crypto = rustls::ServerConfig::builder_with_provider(crypto_provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)?
        .with_no_client_auth()
        .with_cert_resolver(cert_resolver);
    crypto.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    crypto.send_tls13_tickets = 0;
    Ok(crypto)
}

/// QUIC-wrapped [`build_server_rustls_config_x509_sni`]: the
/// [`quinn::ServerConfig`] a v6 exit serves when it routes several
/// cover-domain certificates by SNI. Path migration is disabled.
///
/// # Errors
/// Same shape as [`make_server_config_x509`].
pub fn make_server_config_x509_sni(
    default_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    default_key: rustls::pki_types::PrivateKeyDer<'static>,
    by_sni: Vec<(
        String,
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<quinn::ServerConfig, WarrenTlsError> {
    let crypto = build_server_rustls_config_x509_sni(
        default_chain,
        default_key,
        by_sni,
        crypto_provider,
        alpns,
    )?;
    quic_server_config(crypto)
}

/// Wraps a built rustls [`ServerConfig`](rustls::ServerConfig) into the
/// [`quinn::ServerConfig`] the exit binds, with path migration disabled
/// (shared by the X.509 server builders).
fn quic_server_config(crypto: rustls::ServerConfig) -> Result<quinn::ServerConfig, WarrenTlsError> {
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    server_cfg.migration(false);
    Ok(server_cfg)
}

/// QUIC-wrapped [`build_client_rustls_config_webpki`]: the
/// [`quinn::ClientConfig`] a v6 client uses to validate the exit's real
/// X.509 chain against `roots` like a browser.
///
/// # Errors
/// Same shape as [`make_client_config`].
pub fn make_client_config_webpki(
    roots: rustls::RootCertStore,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    alpns: &[&[u8]],
) -> Result<quinn::ClientConfig, WarrenTlsError> {
    let crypto = build_client_rustls_config_webpki(roots, crypto_provider, alpns)?;
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    #[test]
    fn make_client_config_builds_with_default_provider() {
        make_client_config(default_crypto_provider(), &[b"h3"])
            .expect("ring provider supports the QUIC initial cipher");
    }

    #[test]
    fn the_key_exchange_floor_is_off_by_default() {
        // Closing below the floor is a retirement step switched on per
        // environment, never a default: an exit built before the hybrid must
        // keep serving the clients that have not been told otherwise.
        assert_eq!(KxFloor::default(), KxFloor::Classical);
        for group in [
            None,
            Some(rustls::NamedGroup::X25519),
            Some(rustls::NamedGroup::secp256r1),
            Some(rustls::NamedGroup::X25519MLKEM768),
        ] {
            assert!(KxFloor::Classical.admits(group), "{group:?}");
        }
    }

    #[test]
    fn the_hybrid_floor_admits_only_the_hybrid_group() {
        assert!(KxFloor::Hybrid.admits(Some(rustls::NamedGroup::X25519MLKEM768)));
        for group in [
            None,
            Some(rustls::NamedGroup::X25519),
            Some(rustls::NamedGroup::secp384r1),
            Some(rustls::NamedGroup::secp256r1),
        ] {
            assert!(!KxFloor::Hybrid.admits(group), "{group:?}");
        }
    }

    #[test]
    fn a_signed_floor_raise_is_applied_and_a_signed_floor_drop_is_ignored() {
        let mut floor = KxFloor::Classical;

        assert_eq!(
            floor.raise_signed("hybrid"),
            Ok(KxFloorChange::Raised {
                from: KxFloor::Classical,
                to: KxFloor::Hybrid
            })
        );
        assert_eq!(floor, KxFloor::Hybrid);

        assert_eq!(
            floor.raise_signed("classical"),
            Ok(KxFloorChange::Kept),
            "a signed statement naming a lower floor, an old one replayed, lowers nothing"
        );
        assert_eq!(
            floor.raise_signed("hybrid"),
            Ok(KxFloorChange::Kept),
            "the floor already held is no change"
        );
        assert_eq!(floor, KxFloor::Hybrid);
        assert!(!floor.admits(Some(rustls::NamedGroup::X25519)));
    }

    #[test]
    fn a_signed_floor_naming_an_unknown_key_exchange_is_refused_and_keeps_the_floor() {
        let mut floor = KxFloor::Classical;
        for name in ["", "Hybrid", "HYBRID", "hybrid ", "pq", "1"] {
            assert_eq!(floor.raise_signed(name), Err(UnknownKxFloor), "{name:?}");
        }
        assert_eq!(floor, KxFloor::Classical);
    }

    #[test]
    fn a_setting_raises_the_key_exchange_floor_and_never_lowers_it() {
        let mut floor = KxFloor::Hybrid;
        assert_eq!(floor.raise(KxFloor::Classical), KxFloorChange::Kept);
        assert_eq!(floor.raise(KxFloor::Hybrid), KxFloorChange::Kept);
        assert_eq!(floor, KxFloor::Hybrid);
    }

    #[test]
    fn every_key_exchange_floor_round_trips_through_its_signed_name() {
        for floor in KxFloor::ALL {
            assert_eq!(KxFloor::from_name(floor.name()), Ok(floor));
        }
        assert_eq!(KxFloor::Classical.name(), "classical");
        assert_eq!(KxFloor::Hybrid.name(), "hybrid");
    }

    #[test]
    fn make_server_config_builds_with_default_provider() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        make_server_config(&key, default_crypto_provider(), &[b"h3"])
            .expect("ring provider supports the QUIC initial cipher");
    }

    #[test]
    fn make_client_config_fails_when_provider_lacks_quic_initial_cipher() {
        // Build a CryptoProvider that *has* providers but no cipher
        // suite at all - rustls will refuse, and our error type must
        // surface NoInitialCipherSuite. This exercises the
        // `From<quinn::crypto::rustls::NoInitialCipherSuite>` impl on
        // a real failure path.
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites.clear();
        let err = make_client_config(Arc::new(provider), &[b"h3"])
            .expect_err("an empty cipher suite list must fail");
        assert!(
            matches!(
                err,
                WarrenTlsError::Rustls(_) | WarrenTlsError::NoInitialCipherSuite
            ),
            "expected NoInitialCipherSuite or rustls error, got {err:?}"
        );
    }

    #[test]
    fn make_server_config_disables_active_path_migration() {
        // Warren is single-path v1 and explicitly disables QUIC active
        // path migration on the server side. Without `.migration(false)`,
        // an attacker who observes the 4-tuple can send a probe from
        // a different IP and trigger PATH_CHALLENGE round-trips that
        // aid timing correlation. Quinn defaults to `migration: true`,
        // so the invariant is asserted on the *final* `ServerConfig`
        // Debug representation (the `migration` field is `pub(crate)`
        // and only reachable through Debug).
        //
        // Side effect: with `migration: false`, Quinn's
        // `TransportParameters::new` propagates
        // `disable_active_migration: true` to the wire-level TP set
        // automatically (see `quinn-proto/src/transport_parameters.rs`
        // line ~163: `disable_active_migration: server_config
        // .is_some_and(|c| !c.migration)`). So a single
        // `.migration(false)` call covers BOTH the server-side
        // enforcement AND the client-facing TP annonce.
        let key = SigningKey::from_bytes(&[2u8; 32]);
        let cfg = make_server_config(&key, default_crypto_provider(), &[b"h3"])
            .expect("server config builds");
        let dbg = format!("{cfg:?}");
        assert!(
            dbg.contains("migration: false"),
            "make_server_config MUST disable active path migration. \
             Server config Debug did not contain `migration: false`."
        );
    }
}

#[cfg(all(test, feature = "pq"))]
mod pq_tests {
    use super::pq_crypto_provider;

    /// The PQ provider must offer the hybrid group FIRST (so the handshake
    /// negotiates post-quantum key agreement whenever the peer supports it) and
    /// STILL offer classical `X25519` as the mandatory fallback: PQ is additive,
    /// never a substitution that could strand a classical-only peer.
    #[test]
    fn pq_provider_offers_hybrid_first_then_classical_fallback() {
        let provider = pq_crypto_provider();
        let names: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names.first().copied(),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "the hybrid PQ group must be offered first"
        );
        assert!(
            names.contains(&rustls::NamedGroup::X25519),
            "classical X25519 must remain offered as the additive fallback"
        );
    }

    /// The PQ provider must still satisfy the QUIC initial-cipher requirement so
    /// `make_client_config` builds: aws-lc-rs ships `TLS_AES_128_GCM_SHA256`.
    #[test]
    fn pq_provider_builds_a_client_config() {
        super::make_client_config(pq_crypto_provider(), &[b"h3"])
            .expect("aws-lc-rs provider supports the QUIC initial cipher");
    }
}
