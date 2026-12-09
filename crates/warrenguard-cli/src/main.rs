//! `warrenguard` - reference CLI driving the WarrenGuard engine as a generic
//! VPN-over-QUIC tool, with no Warren backend in the path ("like WireGuard").
//!
//! Subcommands:
//! - `keygen` - print a fresh node key: a 32-byte seed (the secret to keep) and
//!   its `ed25519:<base64>` public key (the value a peer pins, like WireGuard's
//!   `PublicKey=`).
//! - `serve`  - bind a multi-hop exit (the datapath the Warren desktop app
//!   dials), admit every peer that completes the handshake (no control-plane),
//!   allocate one tunnel IP per connection, and serve until interrupted. It
//!   terminates the post-quantum seal it derives from its identity, and the
//!   classical one.
//! - `masque-forward` - forward local TCP and UDP through an HTTP/3 proxy
//!   ingress (`warrenguard-masque`), the way a browser handed that proxy does.
//!
//! The identity layer is pulled with `default-features = false` (no BIP39): keys
//! are raw seeds, so a deployer can source them from a file / KMS / `keygen`.
//!
//! ## Two things this CLI refuses to do by accident
//!
//! `serve` admits every peer that completes the handshake: this CLI carries no
//! allowlist and no token admission, so a reachable exit is an exit anybody can
//! use. It therefore binds loopback by default, and a bind on any other address
//! requires the explicit [`ALLOW_OPEN_EXIT_FLAG`]. Deployers put their own
//! admission in front of the engine.
//!
//! A durable identity or an admission token passed in the process arguments is
//! readable by every local account through `ps`, so both are also accepted from
//! a protected file (`--seed-file`, `--credential-file`); see [`mod@secret`] and
//! the migration note in `README.md`.

mod masque_forward;
mod secret;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use parking_lot::Mutex;
use quinn::Endpoint;
use warrenguard_identity::derive_node_key;
use warrenguard_multihop::exit_string::ExitString;
use warrenguard_multihop::{
    ExitId, KemSuite, SigAlg, WarrenKemPrivateKey, XWingRecipientSecretKey,
};
use warrenguard_multihop_server::ip_pool::IpAllocator;
use warrenguard_multihop_server::multihop::{
    ExitTerminateCtx, derive_exit_xwing_from_identity, derive_x25519_ikm_from_ed25519,
    derive_x25519_keypair, format_x25519_pubkey_hex, serve_multihop_with_ctx,
};
use warrenguard_transport::RealTun;
use warrenguard_transport_core::{PacketDevice, warren_transport_config_exit_multihop_with_gso};
use zeroize::Zeroizing;

/// Default multi-hop client subnet: every accepted 1-hop connection draws one
/// host from here. A deployer overrides it with `--multihop-subnet`.
const DEFAULT_MULTIHOP_SUBNET: &str = "10.66.0.0/24";
/// Default multi-hop gateway (the exit-side TUN address), inside
/// [`DEFAULT_MULTIHOP_SUBNET`].
const DEFAULT_MULTIHOP_GATEWAY: &str = "10.66.0.1";
/// Default `serve` bind address: loopback.
///
/// This CLI admits every handshaking peer, so the default must not be reachable
/// from off the host. A deployer who wants a reachable exit says so explicitly
/// (see [`ALLOW_OPEN_EXIT_FLAG`]).
const DEFAULT_SERVE_LISTEN: &str = "127.0.0.1:443";
/// The flag an operator must pass before `serve` binds a non-loopback address.
/// Named in the refusal message so the fix is visible at the point of failure.
const ALLOW_OPEN_EXIT_FLAG: &str = "--allow-open-exit";
/// Legacy in-argv identity input. Kept working so existing self-host scripts do
/// not break, but every use warns: the value is world-readable via `ps`.
const LEGACY_SEED_FLAG: &str = "--seed";
/// Legacy in-argv token input, same reasoning as [`LEGACY_SEED_FLAG`].
const LEGACY_CREDENTIAL_FLAG: &str = "--credential";
/// Protected-file identity input: the replacement for [`LEGACY_SEED_FLAG`].
const SEED_FILE_FLAG: &str = "--seed-file";
/// Protected-file token input: the replacement for [`LEGACY_CREDENTIAL_FLAG`].
const CREDENTIAL_FILE_FLAG: &str = "--credential-file";

#[derive(Debug, Parser)]
#[command(name = "warrenguard", about = "Generic WarrenGuard VPN-over-QUIC tool")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a fresh node key (seed + public key).
    Keygen,
    /// Run a multi-hop exit server (what the Warren desktop app dials): the
    /// node terminates the HPKE-sealed multi-hop `/v1` frames, admits every
    /// peer that completes the handshake (no control-plane), and allocates one
    /// tunnel IP per connection. Requires `--seed` (the stable identity the
    /// multi-hop pubkey is bound to) and `--multihop-exit-id`.
    Serve {
        /// Address to bind the QUIC server on. Defaults to loopback because
        /// this CLI admits every handshaking peer: a reachable bind is an
        /// explicit decision, taken with `--allow-open-exit`.
        #[arg(long, default_value = DEFAULT_SERVE_LISTEN)]
        listen: SocketAddr,
        /// Serve an open exit on a non-loopback `--listen` address. Without
        /// this flag such a bind is refused. The flag grants network exposure,
        /// not admission control: `serve` still admits every peer that
        /// completes the handshake.
        #[arg(long)]
        allow_open_exit: bool,
        /// 32-byte node seed as hex (64 chars). Required: the multi-hop pubkey
        /// is derived from this stable Ed25519 identity, so an ephemeral one
        /// would rotate the published pubkey on every restart.
        ///
        /// Insecure legacy form: an argument value is readable by every local
        /// account through `ps`. Prefer `--seed-file`.
        #[arg(long, value_name = "HEX")]
        seed: Option<secret::Secret>,
        /// Read the node seed from a file: the 64 hex characters `keygen`
        /// prints, with surrounding whitespace ignored. The file must not be
        /// readable or writable by group or others (`chmod 600`). A `/dev/fd/N`
        /// path works too, for a descriptor inherited from a supervisor that
        /// never writes the seed to disk.
        #[arg(long, value_name = "FILE", conflicts_with = "seed")]
        seed_file: Option<PathBuf>,
        /// 16-byte exit identifier as 32 hex chars. Bound into every sealed
        /// frame so a client's packets target this exit.
        #[arg(long = "multihop-exit-id", value_name = "32-hex")]
        multihop_exit_id: Option<String>,
        /// Path to a raw 32-byte X25519 IKM file. When omitted, the multi-hop
        /// IKM is derived deterministically from the same Ed25519 identity as
        /// `--seed`, so the published pubkey rotates only when the identity
        /// does. Supply a file to rotate the multi-hop key independently.
        #[arg(long = "multihop-x25519-ikm", value_name = "FILE")]
        multihop_x25519_ikm: Option<String>,
        /// Client subnet the exit allocates tunnel IPs from, `A.B.C.D/prefix`.
        #[arg(long = "multihop-subnet", value_name = "CIDR", default_value = DEFAULT_MULTIHOP_SUBNET)]
        multihop_subnet: String,
        /// Gateway address (the exit-side TUN host) inside `--multihop-subnet`.
        #[arg(long = "multihop-gateway", value_name = "IP", default_value = DEFAULT_MULTIHOP_GATEWAY)]
        multihop_gateway: Ipv4Addr,
    },
    /// Forward local TCP and UDP through an HTTP/3 proxy ingress: each local
    /// TCP connection becomes a CONNECT tunnel, each local UDP source a
    /// CONNECT-UDP tunnel, on one QUIC connection to the proxy.
    MasqueForward {
        /// The proxy, `host:port`; the host is validated against WebPKI.
        #[arg(long, value_name = "HOST:PORT")]
        proxy: String,
        /// Dial this address instead of resolving the proxy host, keeping the
        /// certificate validation on the host name (a node not yet in DNS).
        #[arg(long, value_name = "IP:PORT")]
        proxy_addr: Option<SocketAddr>,
        /// The credential presented as the Basic password (the browser-proxy
        /// token, base64url).
        ///
        /// Insecure legacy form: an argument value is readable by every local
        /// account through `ps`. Prefer `--credential-file`.
        #[arg(long, value_name = "TOKEN")]
        credential: Option<secret::Secret>,
        /// Read the proxy credential from a file instead of the arguments.
        /// Same permission rule as `serve --seed-file` (`chmod 600`); the
        /// trailing newline of a one-line file is ignored.
        #[arg(long, value_name = "FILE", conflicts_with = "credential")]
        credential_file: Option<PathBuf>,
        /// A TCP mapping `local:port=host:port`; repeatable.
        #[arg(long = "tcp", value_name = "LOCAL=TARGET")]
        tcp: Vec<masque_forward::Mapping>,
        /// A UDP mapping `local:port=host:port`; repeatable.
        #[arg(long = "udp", value_name = "LOCAL=TARGET")]
        udp: Vec<masque_forward::Mapping>,
        /// A PEM bundle to trust instead of the Mozilla roots (a test CA).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
}

/// `ed25519:<base64>` is the WireGuard-analog public-key display: a short,
/// copy-pasteable identity a peer pins.
fn format_pubkey(pk: &[u8; 32]) -> String {
    format!("ed25519:{}", data_encoding::BASE64.encode(pk))
}

fn parse_seed(hex_seed: &str) -> Result<Zeroizing<[u8; 32]>> {
    // The decode error names the offending character and its position, which
    // would copy a byte of a malformed seed into a log line; it is rewritten
    // generically for the same reason the decode buffer is scrubbed below.
    let raw = Zeroizing::new(
        hex::decode(hex_seed.trim())
            .map_err(|_| anyhow::anyhow!("seed must be 64 hex characters (0-9a-f)"))?,
    );
    let seed: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("seed must be exactly 32 bytes (64 hex chars)"))?;
    Ok(Zeroizing::new(seed))
}

/// Refuses to serve an open exit on a reachable address unless the operator
/// asked for it by name.
///
/// `serve` admits every peer that completes the handshake: it has no allowlist
/// and no token admission, so the bind address is the only thing between a
/// self-hoster's test exit and a relay anybody on the network can dial. Loopback
/// stays permitted without the flag because it is unreachable from off the host.
///
/// # Errors
///
/// Any non-loopback address without `allow_open_exit`.
fn ensure_listen_is_deliberate(listen: SocketAddr, allow_open_exit: bool) -> Result<()> {
    if allow_open_exit || listen.ip().is_loopback() {
        return Ok(());
    }
    bail!(
        "refusing to serve an open exit on {listen}: it admits every peer that completes \
         the handshake, so a reachable bind must be explicit. Pass {ALLOW_OPEN_EXIT_FLAG} \
         to accept that exposure, or keep the loopback default ({DEFAULT_SERVE_LISTEN})."
    )
}

/// Resolves a secret given either in the process arguments (legacy) or in a
/// protected file.
///
/// Exactly one source may be given; `None` means neither was, which the caller
/// turns into its own "required" error. The argv form keeps working, because
/// removing a flag from a deployed command line is a migration, not a fix; it
/// warns on every use instead.
///
/// # Errors
///
/// Both sources given, or the file fails [`secret::read_secret_file`]'s checks.
fn resolve_secret_input(
    from_argv: Option<secret::Secret>,
    from_file: Option<&PathBuf>,
    legacy_flag: &str,
    file_flag: &str,
) -> Result<Option<secret::Secret>> {
    match (from_argv, from_file) {
        (Some(value), None) => {
            eprintln!(
                "warning: {legacy_flag} exposes the secret to every local account through \
                 `ps`; prefer {file_flag} with a `chmod 600` file"
            );
            Ok(Some(value))
        }
        (None, Some(path)) => secret::read_secret_file(path).map(Some),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => bail!("give either {legacy_flag} or {file_flag}, not both"),
    }
}

/// Parse a `--multihop-exit-id` (32 hex chars = 16 bytes) into an [`ExitId`].
/// A malformed value fails the whole serve invocation rather than silently
/// binding a zero or truncated id.
fn parse_multihop_exit_id(hex_id: &str) -> Result<ExitId> {
    ExitId::from_hex(hex_id.trim())
        .with_context(|| format!("--multihop-exit-id must be 32 hex chars, got: {hex_id}"))
}

/// Parse `A.B.C.D/prefix` into its network address and prefix length. The exit
/// uses these to size both the IP pool and its TUN.
fn parse_multihop_subnet(subnet: &str) -> Result<(Ipv4Addr, u8)> {
    let (net_str, prefix_str) = subnet
        .split_once('/')
        .with_context(|| format!("--multihop-subnet must be A.B.C.D/prefix, got: {subnet}"))?;
    let network: Ipv4Addr = net_str
        .parse()
        .with_context(|| format!("--multihop-subnet network is not a valid IPv4: {net_str}"))?;
    let prefix_len: u8 = prefix_str
        .parse()
        .with_context(|| format!("--multihop-subnet prefix is not a number: {prefix_str}"))?;
    Ok((network, prefix_len))
}

/// Build the multi-hop IP pool over `network/prefix_len` with `gateway`
/// reserved for the exit-side TUN, wrapped for shared access across the
/// per-connection spawn loop.
fn build_multihop_ip_allocator(
    network: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
) -> Result<Arc<Mutex<IpAllocator>>> {
    let allocator = IpAllocator::new(network, prefix_len, gateway).with_context(|| {
        format!("build IP allocator for {network}/{prefix_len} gateway {gateway}")
    })?;
    Ok(Arc::new(Mutex::new(allocator)))
}

/// Resolve the 32-byte X25519 multi-hop IKM: read it from `ikm_file` when
/// given (independent rotation), otherwise derive it deterministically from
/// the exit's Ed25519 identity so the published pubkey is bound to it.
///
/// The file holds secret material, so it goes through the same permission check
/// as the seed file and the bytes are zeroized on drop.
fn resolve_multihop_ikm(
    ikm_file: Option<&str>,
    signing_key: &SigningKey,
) -> Result<Zeroizing<[u8; 32]>> {
    match ikm_file {
        Some(path) => {
            let bytes = secret::read_secret_bytes(std::path::Path::new(path))?;
            let ikm: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow::anyhow!(
                    "--multihop-x25519-ikm file must be exactly 32 bytes, got {}",
                    bytes.len()
                )
            })?;
            Ok(Zeroizing::new(ikm))
        }
        None => Ok(Zeroizing::new(derive_x25519_ikm_from_ed25519(signing_key))),
    }
}

/// The post-quantum seal `serve` terminates, derived from the exit's identity
/// with the function the fleet exit calls: the X-Wing secret, and the
/// encapsulation key a client seals to. `None` when `--multihop-x25519-ikm`
/// keys the multi-hop key apart from the identity: the classical half of the
/// X-Wing key would then differ from the published key, so the exit stays
/// classical, as the fleet exit does in the same case.
#[allow(clippy::type_complexity)]
fn multihop_pq_seal(
    signing_key: &SigningKey,
    separate_multihop_key: bool,
) -> Result<Option<(Arc<XWingRecipientSecretKey>, Vec<u8>)>> {
    if separate_multihop_key {
        return Ok(None);
    }
    let (secret, encapsulation_key) = derive_exit_xwing_from_identity(signing_key)
        .context("derive the post-quantum seal from the identity")?;
    Ok(Some((Arc::new(secret), encapsulation_key)))
}

/// The line `serve` prints after the four values: the seal suites the exit
/// accepts ([`ExitTerminateCtx::accepted_seal_suites`]), strongest first, by
/// registry text id. An exit left without its post-quantum seal by a separate
/// multi-hop key file says why.
fn multihop_seal_line(accepted: &[KemSuite], separate_multihop_key: bool) -> String {
    let ids: Vec<&str> = accepted.iter().map(|suite| suite.text_id()).collect();
    let why = if separate_multihop_key {
        " (post-quantum off: the multi-hop key file is not derived from the identity)"
    } else {
        ""
    };
    format!("seal suites       {}{why}\n", ids.join(" "))
}

/// The line `serve` prints after the seal line: the exit string a client
/// pastes, carrying the exit id, the identity key, and the key of every seal
/// suite in `accepted` (the suites the exit terminates, strongest first).
/// Built by the engine's writer, so a client reads it with
/// [`ExitString::read`] and nothing else.
fn multihop_exit_string_line(
    exit_id: ExitId,
    identity_key: &[u8],
    classical_key: &[u8],
    pq_encapsulation_key: Option<&[u8]>,
    accepted: &[KemSuite],
) -> Result<String> {
    let mut seal_keys = Vec::with_capacity(accepted.len());
    for &suite in accepted {
        let key = if suite == KemSuite::FROZEN_CLASSICAL {
            classical_key.to_vec()
        } else if suite == KemSuite::FROZEN_HYBRID {
            // The hybrid key is its post-quantum half then the classical key,
            // the encoding the suite gives its public key.
            let lattice = pq_encapsulation_key
                .context("the exit terminates the hybrid seal without its key")?;
            [lattice, classical_key].concat()
        } else {
            bail!(
                "the exit terminates seal suite {}, which serve cannot list yet",
                suite.text_id()
            );
        };
        seal_keys.push((suite, key));
    }
    let exit = ExitString::new(
        exit_id,
        vec![(SigAlg::FROZEN_FORMATS, identity_key.to_vec())],
        seal_keys,
    )
    .context("build the exit string")?;
    Ok(format!("exit string       {}\n", exit.write()))
}

/// The terminate context of a self-hosted exit: admit-all (no allowlist), no
/// token admitter, no DAITA, one IPv4 pool, and the post-quantum seal when
/// the exit has one. Spawns the context's TUN pump, so it runs inside the
/// runtime.
fn multihop_exit_ctx<T: PacketDevice + Clone>(
    exit_priv: WarrenKemPrivateKey,
    exit_id: ExitId,
    tun: T,
    ip_allocator: Arc<Mutex<IpAllocator>>,
    pq_seal: Option<Arc<XWingRecipientSecretKey>>,
) -> ExitTerminateCtx<T> {
    let ctx = ExitTerminateCtx::new(
        exit_priv,
        exit_id,
        tun,
        None,
        None,
        ip_allocator,
        None,
        None,
    );
    match pq_seal {
        Some(secret) => ctx.with_xwing_secret(secret),
        None => ctx,
    }
}

/// The four values a self-hoster pastes into a client's custom-exit form: the
/// exit id, the X25519 multi-hop pubkey, the Ed25519 RPK pubkey, and the bind
/// endpoint. Rendered as a block so the exact shape is directly testable.
fn multihop_identity_block(
    exit_id: &ExitId,
    x25519_pubkey_hex: &str,
    ed25519_pubkey: &[u8; 32],
    listen: SocketAddr,
) -> String {
    format!(
        "multihop exit-id  {}\nmultihop pubkey   {}\npublic key        {}\nlistening         {}\n",
        exit_id.to_hex(),
        x25519_pubkey_hex,
        format_pubkey(ed25519_pubkey),
        listen,
    )
}

/// Build the QUIC server endpoint for the multi-hop exit: an Ed25519 raw-public
/// key TLS config (RPK-via-SNI) with ALPN
/// `h3`, plus the exit multi-hop inbound transport profile (no Initial padding,
/// which stalls the handshake on a low-PMTU path).
fn build_multihop_endpoint(listen: SocketAddr, signing_key: &SigningKey) -> Result<Endpoint> {
    // The server provider: the hybrid for a client that offers it, and every
    // classical group a client built before it may list.
    let provider = warrenguard_tls::exit_server_crypto_provider();
    let mut server_cfg =
        warrenguard_tls::make_server_config(signing_key, provider, &[warrenguard_config::ALPN_H3])
            .map_err(|e| anyhow::anyhow!("build multi-hop TLS server config: {e}"))?;
    server_cfg.transport_config(warren_transport_config_exit_multihop_with_gso(true));
    Endpoint::server(server_cfg, listen)
        .with_context(|| format!("bind the multi-hop exit on {listen}"))
}

/// Serve a multi-hop-1-hop exit until interrupted: derive and print the node's
/// multi-hop identity, then terminate the HPKE multi-hop datapath onto a real
/// TUN, admitting every peer and drawing one tunnel IP per connection.
async fn serve_multihop(
    listen: SocketAddr,
    signing_key: SigningKey,
    exit_id: ExitId,
    multihop_key_file: Option<&str>,
    network: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
) -> Result<()> {
    let x25519_ikm = resolve_multihop_ikm(multihop_key_file, &signing_key)?;
    let (exit_priv, exit_pub) =
        derive_x25519_keypair(&x25519_ikm[..]).context("derive the X25519 multi-hop keypair")?;
    let separate_multihop_key = multihop_key_file.is_some();
    let pq_seal = multihop_pq_seal(&signing_key, separate_multihop_key)?;
    let x25519_pubkey_hex = format_x25519_pubkey_hex(&exit_pub);
    let rpk = signing_key.verifying_key().to_bytes();

    let endpoint = build_multihop_endpoint(listen, &signing_key)?;
    let ip_allocator = build_multihop_ip_allocator(network, prefix_len, gateway)?;
    let tun = RealTun::create_with_ipv4(gateway, prefix_len)
        .await
        .context("create the exit-side TUN (need root / CAP_NET_ADMIN)")?;

    // A self-host serve has no control-plane. The terminator loops until the
    // endpoint closes.
    let (pq_secret, pq_encapsulation_key) = match pq_seal {
        Some((secret, encapsulation_key)) => (Some(secret), Some(encapsulation_key)),
        None => (None, None),
    };
    let ctx = multihop_exit_ctx(exit_priv, exit_id, tun, ip_allocator, pq_secret);
    let classical_key =
        hex::decode(&x25519_pubkey_hex).context("decode the multi-hop pubkey just encoded")?;
    let exit_string_line = multihop_exit_string_line(
        exit_id,
        &rpk,
        &classical_key,
        pq_encapsulation_key.as_deref(),
        &ctx.accepted_seal_suites(),
    )?;

    // This print is the point of the mode: it hands the operator the four
    // values a client needs to dial this self-hosted node. The seal line and
    // the exit string follow them, so a reader of the four stays unchanged.
    print!(
        "{}{}{}",
        multihop_identity_block(&exit_id, &x25519_pubkey_hex, &rpk, listen),
        multihop_seal_line(&ctx.accepted_seal_suites(), separate_multihop_key),
        exit_string_line,
    );

    serve_multihop_with_ctx(endpoint, ctx)
        .await
        .context("multi-hop serve loop")?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    match Cli::parse().cmd {
        Command::Keygen => {
            let mut seed = Zeroizing::new([0u8; 32]);
            rand::fill(&mut *seed);
            let key = derive_node_key(&seed);
            let pubkey = key.verifying_key().to_bytes();
            // The seed is deliberately printed (that is the whole point of
            // `keygen`: it is the secret the operator must save); only the
            // in-process buffer is zeroized on drop.
            println!("seed       {}", hex::encode(*seed));
            println!("public key {}", format_pubkey(&pubkey));
        }

        Command::MasqueForward {
            proxy,
            proxy_addr,
            credential,
            credential_file,
            tcp,
            udp,
            ca,
        } => {
            let credential = resolve_secret_input(
                credential,
                credential_file.as_ref(),
                LEGACY_CREDENTIAL_FLAG,
                CREDENTIAL_FILE_FLAG,
            )?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "masque-forward requires {LEGACY_CREDENTIAL_FLAG} or {CREDENTIAL_FILE_FLAG}"
                )
            })?;
            masque_forward::run(proxy, proxy_addr, credential, tcp, udp, ca).await?;
        }

        Command::Serve {
            listen,
            allow_open_exit,
            seed,
            seed_file,
            multihop_exit_id,
            multihop_x25519_ikm,
            multihop_subnet,
            multihop_gateway,
        } => {
            // Before any privileged work: this CLI has no admission control, so
            // a reachable bind is a decision the operator has to make on
            // purpose.
            ensure_listen_is_deliberate(listen, allow_open_exit)?;

            // The multi-hop identity (QUIC RPK + the derived X25519 key) must be
            // stable, so a self-host serve requires a seed: an ephemeral
            // identity would rotate the published pubkey on every restart and
            // break every client pinning it.
            let seed =
                resolve_secret_input(seed, seed_file.as_ref(), LEGACY_SEED_FLAG, SEED_FILE_FLAG)?;
            let signing_key = match seed {
                Some(s) => derive_node_key(&*parse_seed(s.expose())?),
                None => bail!(
                    "serve requires {LEGACY_SEED_FLAG} or {SEED_FILE_FLAG}: the multi-hop \
                     pubkey is derived from a stable Ed25519 identity, so an ephemeral one \
                     would break client pins"
                ),
            };
            let exit_id_hex = multihop_exit_id.ok_or_else(|| {
                anyhow::anyhow!("serve requires --multihop-exit-id <32 hex chars>")
            })?;
            let exit_id = parse_multihop_exit_id(&exit_id_hex)?;
            let (network, prefix_len) = parse_multihop_subnet(&multihop_subnet)?;
            serve_multihop(
                listen,
                signing_key,
                exit_id,
                multihop_x25519_ikm.as_deref(),
                network,
                prefix_len,
                multihop_gateway,
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seed_requires_exactly_32_bytes() {
        assert_eq!(
            *parse_seed(&hex::encode([7u8; 32])).expect("32 bytes"),
            [7u8; 32]
        );
        assert!(parse_seed(&hex::encode([0u8; 31])).is_err(), "too short");
        assert!(parse_seed("zz").is_err(), "not hex");
    }

    /// Dials an endpoint bound by [`build_multihop_endpoint`] with a client
    /// offering exactly `groups`; returns the group the handshake settled on.
    async fn serve_dial_with_groups(
        groups: &[&'static dyn quinn::rustls::crypto::SupportedKxGroup],
    ) -> Option<quinn::rustls::NamedGroup> {
        let signing_key = derive_node_key(&[0x52u8; 32]);
        let endpoint = build_multihop_endpoint((Ipv4Addr::LOCALHOST, 0).into(), &signing_key)
            .expect("bind loopback exit");
        let addr = endpoint.local_addr().expect("exit local addr");
        let accept = tokio::spawn(async move {
            let conn = endpoint.accept().await.expect("incoming").await;
            (endpoint, conn)
        });
        let provider = std::sync::Arc::new(quinn::rustls::crypto::CryptoProvider {
            kx_groups: groups.to_vec(),
            ..quinn::rustls::crypto::ring::default_provider()
        });
        let client_cfg =
            warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
                .expect("client config builds");
        let client_ep =
            Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("loopback client binds");
        let sni = warrenguard_tls::name::encode(warrenguard_tls::WarrenPubkey::from_bytes(
            signing_key.verifying_key().to_bytes(),
        ));
        let conn = client_ep
            .connect_with(client_cfg, addr, &sni)
            .expect("connect call accepted")
            .await
            .expect("handshake completes against the serve endpoint");
        let group = warrenguard_tls::negotiated_kx_group(&conn);
        conn.close(0u32.into(), b"");
        let _ = accept.await;
        group
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_accepts_the_hybrid_and_a_client_that_lists_one_classical_group() {
        // A self-hosted exit is a custom exit: the hybrid for a client that
        // offers it, and every classical group a client built before it lists.
        assert_eq!(
            serve_dial_with_groups(warrenguard_tls::CLIENT_KX_GROUPS).await,
            Some(quinn::rustls::NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            serve_dial_with_groups(&[quinn::rustls::crypto::ring::kx_group::SECP256R1]).await,
            Some(quinn::rustls::NamedGroup::secp256r1)
        );
    }

    #[test]
    fn parse_seed_returns_zeroizing_seed() {
        // Minor defect fix: a 32-byte node seed is secret material, so
        // `parse_seed` must hand it back wrapped in `Zeroizing` (scrubbed on
        // drop) rather than a bare `[u8; 32]`. The explicit type annotation
        // makes this a compile-time check.
        let seed: Zeroizing<[u8; 32]> =
            parse_seed(&hex::encode([9u8; 32])).expect("32 bytes parses");
        assert_eq!(*seed, [9u8; 32]);
    }

    #[test]
    fn serve_parses_the_multihop_flags() {
        let cli = Cli::try_parse_from([
            "warrenguard",
            "serve",
            "--multihop-exit-id",
            "aabbccddeeff00112233445566778899",
            "--multihop-subnet",
            "10.9.0.0/24",
            "--multihop-gateway",
            "10.9.0.1",
        ])
        .expect("valid serve invocation");
        match cli.cmd {
            Command::Serve {
                multihop_exit_id,
                multihop_subnet,
                multihop_gateway,
                ..
            } => {
                assert_eq!(
                    multihop_exit_id.as_deref(),
                    Some("aabbccddeeff00112233445566778899")
                );
                assert_eq!(multihop_subnet, "10.9.0.0/24");
                assert_eq!(multihop_gateway, Ipv4Addr::new(10, 9, 0, 1));
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn serve_defaults_the_subnet_and_gateway() {
        // The self-hoster gets a working pool without naming a subnet.
        let cli = Cli::try_parse_from([
            "warrenguard",
            "serve",
            "--multihop-exit-id",
            "aabbccddeeff00112233445566778899",
        ])
        .expect("valid serve invocation");
        match cli.cmd {
            Command::Serve {
                multihop_subnet,
                multihop_gateway,
                ..
            } => {
                assert_eq!(multihop_subnet, DEFAULT_MULTIHOP_SUBNET);
                assert_eq!(multihop_gateway, Ipv4Addr::new(10, 66, 0, 1));
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn parse_multihop_exit_id_accepts_32_hex_and_rejects_bad_length() {
        let id =
            parse_multihop_exit_id("aabbccddeeff00112233445566778899").expect("32 hex chars parse");
        assert_eq!(
            id.as_bytes(),
            &[
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                0x88, 0x99
            ]
        );
        assert!(parse_multihop_exit_id("aabb").is_err(), "too short");
        assert!(parse_multihop_exit_id("zz").is_err(), "not hex");
    }

    #[test]
    fn parse_multihop_subnet_splits_network_and_prefix() {
        let (net, prefix) = parse_multihop_subnet("10.66.0.0/24").expect("valid CIDR");
        assert_eq!(net, Ipv4Addr::new(10, 66, 0, 0));
        assert_eq!(prefix, 24);
        assert!(
            parse_multihop_subnet("10.66.0.0").is_err(),
            "missing prefix"
        );
        assert!(
            parse_multihop_subnet("not-an-ip/24").is_err(),
            "bad network"
        );
    }

    #[test]
    fn build_multihop_ip_allocator_builds_a_usable_pool_and_rejects_a_bad_gateway() {
        let alloc = build_multihop_ip_allocator(
            Ipv4Addr::new(10, 66, 0, 0),
            24,
            Ipv4Addr::new(10, 66, 0, 1),
        )
        .expect("/24 pool builds");
        {
            let mut guard = alloc.lock();
            let ip = guard.allocate(1).expect("pool hands out a host");
            assert_ne!(ip, Ipv4Addr::new(10, 66, 0, 1), "never the gateway");
        }
        // A gateway outside the subnet must fail closed, not silently pick one.
        assert!(
            build_multihop_ip_allocator(
                Ipv4Addr::new(10, 66, 0, 0),
                24,
                Ipv4Addr::new(192, 168, 1, 1)
            )
            .is_err(),
            "a gateway outside the subnet must be rejected"
        );
    }

    #[test]
    fn resolve_multihop_ikm_derives_from_identity_when_no_file() {
        // No file: the IKM must equal the identity-bound derivation, so the
        // published pubkey is stable across restarts of the same identity.
        let sk = derive_node_key(&[0x51u8; 32]);
        let ikm = resolve_multihop_ikm(None, &sk).expect("derive from identity");
        assert_eq!(
            *ikm,
            derive_x25519_ikm_from_ed25519(&sk),
            "the no-file path must reuse the identity-bound IKM"
        );
        assert_ne!(*ikm, [0u8; 32], "a real derivation is never all zero");
    }

    #[test]
    fn multihop_identity_block_carries_all_four_values() {
        // The block is the operator's whole payload; a missing line would leave
        // a self-hoster unable to dial. Assert every value is present.
        let exit_id = ExitId::from_bytes([0xAB; 16]);
        let x25519_hex = "1".repeat(64);
        let rpk = [0x22u8; 32];
        let listen: SocketAddr = "203.0.113.7:443".parse().expect("addr");
        let block = multihop_identity_block(&exit_id, &x25519_hex, &rpk, listen);
        assert!(block.contains(&exit_id.to_hex()), "exit id present");
        assert!(
            block.contains(&x25519_hex),
            "x25519 multihop pubkey present"
        );
        assert!(block.contains(&format_pubkey(&rpk)), "ed25519 RPK present");
        assert!(block.contains("203.0.113.7:443"), "bind endpoint present");
    }

    #[test]
    fn multihop_identity_derivation_is_a_stable_nonzero_golden_pubkey() {
        // Frozen crypto vector: a fixed Ed25519 seed must always derive this
        // exact X25519 multi-hop pubkey through the same pipeline the operator
        // helper `warren-exit-multihop-pubkey` runs (derive_node_key -> HKDF
        // IKM -> RFC 9180 DeriveKeyPair). Any change to a frozen derivation
        // constant flips this hex, so it is a real regression anchor, not a
        // tautology.
        let sk = derive_node_key(&[0x51u8; 32]);
        let ikm = derive_x25519_ikm_from_ed25519(&sk);
        let (_priv, pubk) = derive_x25519_keypair(&ikm).expect("derive keypair from a 32-byte IKM");
        let got = format_x25519_pubkey_hex(&pubk);
        assert_eq!(got.len(), 64, "x25519 pubkey renders as 64 lowercase hex");
        assert_ne!(got, "0".repeat(64), "derived pubkey must be non-zero");
        assert_eq!(
            got, "934d5d7fcc1e60dd66f59a243908b279eb3fe683a1ba9d00e0dedec1f3cdd067",
            "frozen multi-hop identity derivation regression anchor"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multihop_serve_hands_a_dialing_client_a_valid_ip_assign() {
        use std::time::Duration;

        use rand_core::{OsRng, UnwrapErr};
        use warrenguard_multihop::{ClientSession, decode_frame, encode_frame};
        use warrenguard_transport_core::FakeTun;
        use warrenguard_wire::WarrenPubkey;

        // The multi-hop setup handshake rides a reliable bidi stream (seq 0),
        // not a datagram: the client writes the sealed IpRequest, finishes the
        // send side, and reads the sealed reply off the same stream.
        async fn setup_ip_assign(
            conn: &quinn::Connection,
            session: &ClientSession,
        ) -> warrenguard_multihop::IpAssignment {
            let request = session
                .seal_setup_request(None, None, false, false, 0, 0)
                .expect("seal the setup IpRequest");
            let bytes = encode_frame(&request).expect("encode request");
            let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
            send.write_all(&bytes).await.expect("write setup request");
            send.finish().expect("finish setup send");
            let reply = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64 * 1024))
                .await
                .expect("setup reply must arrive")
                .expect("read the setup reply bytes");
            let reply_frame = decode_frame(&reply).expect("decode the reply frame");
            session
                .open_setup_reply(&reply_frame)
                .expect("the exit must grant an IpAssign")
        }

        // Exit identity + multi-hop keypair, exactly as `serve --multihop`
        // derives them from a seed.
        let signing_key = derive_node_key(&[0x51u8; 32]);
        let exit_id = ExitId::from_bytes([0xAA; 16]);
        let ikm = derive_x25519_ikm_from_ed25519(&signing_key);
        let (exit_priv, exit_pub) =
            derive_x25519_keypair(&ikm).expect("derive the exit multi-hop keypair");

        // Bind the exit server through the very builder the CLI uses, then run
        // the terminator against a FakeTun (no root needed) with an IP pool.
        let listen: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        let endpoint = build_multihop_endpoint(listen, &signing_key).expect("bind loopback exit");
        let addr = endpoint.local_addr().expect("exit local addr");
        let ip_allocator = build_multihop_ip_allocator(
            Ipv4Addr::new(10, 66, 0, 0),
            24,
            Ipv4Addr::new(10, 66, 0, 1),
        )
        .expect("/24 pool builds");

        let serve = tokio::spawn(serve_multihop_with_ctx(
            endpoint,
            multihop_exit_ctx(exit_priv, exit_id, FakeTun::new(), ip_allocator, None),
        ));

        // A real multi-hop client dials the exit's RPK-via-SNI endpoint.
        let provider = warrenguard_tls::default_crypto_provider();
        let client_cfg =
            warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
                .expect("client config builds");
        let mut client_ep = Endpoint::client((Ipv4Addr::LOCALHOST, 0).into())
            .expect("loopback client endpoint binds");
        client_ep.set_default_client_config(client_cfg);
        let exit_rpk = WarrenPubkey::from_bytes(signing_key.verifying_key().to_bytes());
        let sni = warrenguard_tls::name::encode(exit_rpk);
        let conn = client_ep
            .connect(addr, &sni)
            .expect("connect call accepted")
            .await
            .expect("handshake completes against the multi-hop exit");

        // Admit-all setup (no signing key, no PoP): the exit must still grant
        // an IpAssign because it runs with no allowlist.
        let mut rng = UnwrapErr(OsRng);
        let session = ClientSession::new(&exit_pub, exit_id, &mut rng)
            .expect("client HPKE setup against the freshly derived exit pubkey");
        let assign = setup_ip_assign(&conn, &session).await;

        let assigned = Ipv4Addr::from(assign.ipv4);
        assert_eq!(assign.prefix_len, 24, "the assign echoes the pool prefix");
        assert_eq!(
            Ipv4Addr::from(assign.gateway_ipv4),
            Ipv4Addr::new(10, 66, 0, 1),
            "the assign carries the pool gateway"
        );
        // The address is a real host of the configured pool, never the gateway.
        assert_eq!(assigned.octets()[0..3], [10, 66, 0], "inside 10.66.0.0/24");
        assert_ne!(
            assigned,
            Ipv4Addr::new(10, 66, 0, 1),
            "the allocator never hands out the gateway"
        );

        serve.abort();
        drop(conn);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_prints_an_exit_string_that_lists_every_seal_suite_it_terminates() {
        use warrenguard_transport_core::FakeTun;

        let signing_key = derive_node_key(&[0x52u8; 32]);
        let exit_id = ExitId::from_bytes([0xAB; 16]);
        let identity_key = signing_key.verifying_key().to_bytes();
        for separate_multihop_key in [false, true] {
            // The keys and the terminate context exactly as `serve` builds
            // them, with and without a separate multi-hop key file.
            let ikm = derive_x25519_ikm_from_ed25519(&signing_key);
            let (exit_priv, exit_pub) = derive_x25519_keypair(&ikm).expect("keypair");
            let (pq_secret, pq_encapsulation_key) =
                match multihop_pq_seal(&signing_key, separate_multihop_key).expect("derives") {
                    Some((secret, key)) => (Some(secret), Some(key)),
                    None => (None, None),
                };
            let allocator = build_multihop_ip_allocator(
                Ipv4Addr::new(10, 68, 0, 0),
                24,
                Ipv4Addr::new(10, 68, 0, 1),
            )
            .expect("/24 pool builds");
            // The hybrid key the context decapsulates with, taken from its
            // own secret rather than rebuilt the way `serve` builds it.
            let decapsulated_with = pq_secret.as_ref().map(|secret| {
                [secret.mlkem768_ek_bytes(), secret.x25519_pubkey().to_vec()].concat()
            });
            let ctx = multihop_exit_ctx(exit_priv, exit_id, FakeTun::new(), allocator, pq_secret);
            let terminated = ctx.accepted_seal_suites();
            let classical_key = hex::decode(format_x25519_pubkey_hex(&exit_pub)).expect("hex");

            let line = multihop_exit_string_line(
                exit_id,
                &identity_key,
                &classical_key,
                pq_encapsulation_key.as_deref(),
                &terminated,
            )
            .expect("serve's own keys make an exit string");

            let pasted = line
                .strip_prefix("exit string")
                .expect("the line is labelled");
            let read = ExitString::read(pasted).expect("a client reads the printed string");
            assert_eq!(
                read.seal_keys().map(|(suite, _)| suite).collect::<Vec<_>>(),
                terminated,
                "every suite the exit terminates, and only those, strongest first"
            );
            assert_eq!(read.exit_id(), exit_id);
            assert_eq!(
                read.identity_key(SigAlg::FROZEN_FORMATS),
                Some(identity_key.as_slice())
            );
            assert_eq!(
                read.seal_key(KemSuite::FROZEN_CLASSICAL),
                Some(classical_key.as_slice())
            );
            if separate_multihop_key {
                assert_eq!(terminated, vec![KemSuite::FROZEN_CLASSICAL]);
            } else {
                assert!(
                    terminated.contains(&KemSuite::FROZEN_HYBRID),
                    "an identity-derived exit terminates the hybrid seal"
                );
                let hybrid = read
                    .seal_key(KemSuite::FROZEN_HYBRID)
                    .expect("the hybrid key is listed");
                assert_eq!(
                    Some(hybrid),
                    decapsulated_with.as_deref(),
                    "the hybrid key is the one the exit decapsulates with"
                );
                assert_eq!(
                    read.hybrid_encapsulation_key(),
                    pq_encapsulation_key.as_deref()
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn serve_terminates_a_post_quantum_setup_with_the_seal_derived_from_its_identity() {
        use std::time::Duration;

        use rand_core::{OsRng, UnwrapErr};
        use warrenguard_multihop::{
            PqClientSession, WarrenControlMessage, XWingRecipientPublicKey, decode_frame_v2,
            encode_control, encode_frame_v2, ip_assignment_from_setup_plaintext,
        };
        use warrenguard_transport_core::FakeTun;
        use warrenguard_wire::WarrenPubkey;

        // Exit identity, multi-hop key and post-quantum seal, exactly as
        // `serve --multihop` derives them from a seed with no key file.
        let signing_key = derive_node_key(&[0x52u8; 32]);
        let exit_id = ExitId::from_bytes([0xAB; 16]);
        let ikm = derive_x25519_ikm_from_ed25519(&signing_key);
        let (exit_priv, exit_pub) =
            derive_x25519_keypair(&ikm).expect("derive the exit multi-hop keypair");
        let (secret, encapsulation_key) = multihop_pq_seal(&signing_key, false)
            .expect("the seal derives")
            .expect("an identity-derived multi-hop key seals post-quantum");

        let listen: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        let endpoint = build_multihop_endpoint(listen, &signing_key).expect("bind loopback exit");
        let addr = endpoint.local_addr().expect("exit local addr");
        let ip_allocator = build_multihop_ip_allocator(
            Ipv4Addr::new(10, 67, 0, 0),
            24,
            Ipv4Addr::new(10, 67, 0, 1),
        )
        .expect("/24 pool builds");
        let serve = tokio::spawn(serve_multihop_with_ctx(
            endpoint,
            multihop_exit_ctx(
                exit_priv,
                exit_id,
                FakeTun::new(),
                ip_allocator,
                Some(secret),
            ),
        ));

        let provider = warrenguard_tls::default_crypto_provider();
        let client_cfg =
            warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
                .expect("client config builds");
        let mut client_ep = Endpoint::client((Ipv4Addr::LOCALHOST, 0).into())
            .expect("loopback client endpoint binds");
        client_ep.set_default_client_config(client_cfg);
        let sni = warrenguard_tls::name::encode(WarrenPubkey::from_bytes(
            signing_key.verifying_key().to_bytes(),
        ));
        let conn = client_ep
            .connect(addr, &sni)
            .expect("connect call accepted")
            .await
            .expect("handshake completes against the multi-hop exit");

        // A `/v2` client seals to the published multi-hop key and the derived
        // encapsulation key, as a client reading a descriptor would.
        let published: [u8; 32] = hex::decode(format_x25519_pubkey_hex(&exit_pub))
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        let recipient =
            XWingRecipientPublicKey::from_descriptor_bytes(&encapsulation_key, &published)
                .expect("the recipient key builds");
        let session = PqClientSession::new(&recipient, exit_id, &mut UnwrapErr(OsRng))
            .expect("post-quantum client session");
        let request = encode_control(&WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .expect("encode the IpRequest");
        let frame = session
            .seal_setup(&request, 0, 0)
            .expect("seal the v2 setup");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(&encode_frame_v2(&frame).expect("encode v2 setup"))
            .await
            .expect("write setup request");
        send.finish().expect("finish setup send");
        let reply = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64 * 1024))
            .await
            .expect("setup reply must arrive")
            .expect("read the setup reply bytes");
        let plaintext = session
            .open_response(&decode_frame_v2(&reply).expect("a v2 reply frame"))
            .expect("the reply opens under the post-quantum session");
        let assign = ip_assignment_from_setup_plaintext(&plaintext).expect("an IpAssign");
        assert_eq!(Ipv4Addr::from(assign.ipv4).octets()[0..3], [10, 67, 0]);

        serve.abort();
        drop(conn);
    }

    #[tokio::test]
    async fn a_separate_multihop_key_file_keeps_the_exit_classical_and_says_so() {
        use warrenguard_transport_core::FakeTun;

        let signing_key = derive_node_key(&[0x53u8; 32]);
        let exit_ctx = |separate_multihop_key: bool| {
            let ikm = derive_x25519_ikm_from_ed25519(&signing_key);
            let (exit_priv, _) = derive_x25519_keypair(&ikm).expect("keypair");
            let pq_seal = multihop_pq_seal(&signing_key, separate_multihop_key)
                .expect("the seal derives")
                .map(|(secret, _)| secret);
            let pool = build_multihop_ip_allocator(
                Ipv4Addr::new(10, 68, 0, 0),
                24,
                Ipv4Addr::new(10, 68, 0, 1),
            )
            .expect("/24 pool builds");
            multihop_exit_ctx(
                exit_priv,
                ExitId::from_bytes([0xAC; 16]),
                FakeTun::new(),
                pool,
                pq_seal,
            )
        };
        assert!(
            multihop_pq_seal(&signing_key, true)
                .expect("no derivation to fail")
                .is_none(),
            "the classical half of the seal would not match the published key"
        );
        assert_eq!(
            multihop_seal_line(&exit_ctx(true).accepted_seal_suites(), true),
            "seal suites       hpke_x25519_sha256_chacha20poly1305 (post-quantum off: \
             the multi-hop key file is not derived from the identity)\n"
        );
        assert_eq!(
            multihop_seal_line(&exit_ctx(false).accepted_seal_suites(), false),
            "seal suites       xwing_sha256_chacha20poly1305 \
             hpke_x25519_sha256_chacha20poly1305\n"
        );
    }

    #[test]
    fn the_seal_is_derived_from_the_identity_and_stable() {
        let signing_key = derive_node_key(&[0x54u8; 32]);
        let (_, first) = multihop_pq_seal(&signing_key, false)
            .expect("derives")
            .expect("post-quantum");
        let (_, again) = multihop_pq_seal(&signing_key, false)
            .expect("derives")
            .expect("post-quantum");
        let (_, other) = multihop_pq_seal(&derive_node_key(&[0x55u8; 32]), false)
            .expect("derives")
            .expect("post-quantum");
        assert_eq!(first, again, "a restart publishes the same key");
        assert_ne!(first, other, "the key is bound to the identity");
        assert_eq!(first.len(), warrenguard_multihop::XWING_MLKEM_EK_LEN);
    }

    // ---- open-exit exposure ------------------------------------------
    //
    // `serve` admits every peer that completes the handshake: the bind address
    // is the only thing between a test exit and a relay anybody can dial, so it
    // is worth pinning the default and every refusal.

    const TEST_EXIT_ID: &str = "aabbccddeeff00112233445566778899";
    const TEST_SEED_HEX: &str = "399963691b81c92648bc094ce4f7369cd3962a41b431c45e0fcc1e4389cabf25";

    #[test]
    fn serve_defaults_to_a_loopback_bind() {
        let cli = Cli::try_parse_from(["warrenguard", "serve", "--multihop-exit-id", TEST_EXIT_ID])
            .expect("valid serve invocation");
        match cli.cmd {
            Command::Serve {
                listen,
                allow_open_exit,
                ..
            } => {
                assert!(
                    listen.ip().is_loopback(),
                    "the default bind must not be reachable from off the host; got {listen}"
                );
                assert!(!allow_open_exit, "the exposure flag must be off by default");
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn serve_accepts_an_explicit_open_exit() {
        let cli = Cli::try_parse_from([
            "warrenguard",
            "serve",
            "--listen",
            "0.0.0.0:443",
            "--allow-open-exit",
            "--multihop-exit-id",
            TEST_EXIT_ID,
        ])
        .expect("valid serve invocation");
        match cli.cmd {
            Command::Serve {
                listen,
                allow_open_exit,
                ..
            } => {
                assert_eq!(listen, "0.0.0.0:443".parse().expect("addr"));
                assert!(allow_open_exit);
                ensure_listen_is_deliberate(listen, allow_open_exit)
                    .expect("the explicit flag makes the exposure deliberate");
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn loopback_needs_no_exposure_flag() {
        for addr in ["127.0.0.1:443", "[::1]:443"] {
            let listen: SocketAddr = addr.parse().expect("addr");
            ensure_listen_is_deliberate(listen, false)
                .unwrap_or_else(|e| panic!("loopback {addr} must pass without a flag: {e}"));
        }
    }

    #[test]
    fn every_reachable_bind_is_refused_without_the_exposure_flag() {
        // 0.0.0.0 and [::] are the accidental-public cases (a wildcard bind),
        // 203.0.113.7 is the deliberate-but-unflagged one, and 10.0.0.5 is the
        // plausible mistake: an open exit offered to the whole LAN.
        for addr in ["0.0.0.0:443", "[::]:443", "203.0.113.7:443", "10.0.0.5:443"] {
            let listen: SocketAddr = addr.parse().expect("addr");
            let err = ensure_listen_is_deliberate(listen, false)
                .expect_err("a reachable bind must be refused without the flag");
            let text = format!("{err:#}");
            assert!(
                text.contains(ALLOW_OPEN_EXIT_FLAG),
                "the refusal must name the flag that lifts it: {text}"
            );
            assert!(
                text.contains(addr),
                "the refusal must name the address it refused: {text}"
            );
        }
    }

    // ---- secret input -------------------------------------------------

    #[test]
    fn a_seed_and_a_seed_file_are_mutually_exclusive() {
        let err = Cli::try_parse_from([
            "warrenguard",
            "serve",
            "--seed",
            TEST_SEED_HEX,
            "--seed-file",
            "/tmp/seed",
        ])
        .expect_err("two seed sources must be refused");
        let text = format!("{err}");
        assert!(
            text.contains("seed-file") || text.contains("seed"),
            "unexpected clap error: {text}"
        );
    }

    #[test]
    fn a_credential_and_a_credential_file_are_mutually_exclusive() {
        let err = Cli::try_parse_from([
            "warrenguard",
            "masque-forward",
            "--proxy",
            "proxy.example:443",
            "--credential",
            "tok",
            "--credential-file",
            "/tmp/tok",
            "--tcp",
            "127.0.0.1:8080=example.com:80",
        ])
        .expect_err("two credential sources must be refused");
        assert!(
            format!("{err}").contains("credential"),
            "unexpected clap error: {err}"
        );
    }

    #[test]
    fn the_parsed_command_never_renders_a_seed_under_debug() {
        // The argv form keeps working, so the parsed value stays in memory for
        // the whole run: a `Debug` rendering of the CLI (a panic payload, a
        // future log line) must not be the leak that undoes the file form.
        let cli = Cli::try_parse_from([
            "warrenguard",
            "serve",
            "--seed",
            TEST_SEED_HEX,
            "--multihop-exit-id",
            TEST_EXIT_ID,
        ])
        .expect("valid serve invocation");
        let rendered = format!("{cli:?}");
        assert!(
            !rendered.contains(TEST_SEED_HEX),
            "the full seed must never reach a Debug rendering: {rendered}"
        );
        assert!(
            !rendered.contains(&TEST_SEED_HEX[..8]),
            "not even a prefix of the seed may reach a Debug rendering: {rendered}"
        );
    }

    #[test]
    fn a_seed_file_supplies_the_identity_and_needs_no_argv_secret() {
        let dir = crate::secret::tests::TempSecret::new("cli-seed-file");
        let path = dir.write(&format!("{TEST_SEED_HEX}\n"), 0o600);
        let secret = resolve_secret_input(None, Some(&path), LEGACY_SEED_FLAG, SEED_FILE_FLAG)
            .expect("a protected seed file resolves")
            .expect("the file source yields a secret");
        assert_eq!(secret.expose(), TEST_SEED_HEX);
        assert_eq!(
            *parse_seed(secret.expose()).expect("the file content parses"),
            *parse_seed(TEST_SEED_HEX).expect("the argv form parses"),
            "both sources must feed the same identity"
        );
    }

    #[test]
    fn a_world_readable_seed_file_is_refused_by_the_secret_path() {
        let dir = crate::secret::tests::TempSecret::new("cli-seed-file-mode");
        let path = dir.write(TEST_SEED_HEX, 0o644);
        let err = resolve_secret_input(None, Some(&path), LEGACY_SEED_FLAG, SEED_FILE_FLAG)
            .expect_err("a world-readable identity file must be refused");
        assert!(
            format!("{err:#}").contains("chmod 600"),
            "the refusal must say how to fix it: {err:#}"
        );
    }

    #[test]
    fn neither_source_reports_absence_instead_of_inventing_one() {
        assert!(
            resolve_secret_input(None, None, LEGACY_CREDENTIAL_FLAG, CREDENTIAL_FILE_FLAG)
                .expect("absence is not an error at this layer")
                .is_none()
        );
    }

    #[test]
    fn both_sources_are_refused_at_runtime_too() {
        // clap already refuses the pair, but the resolver is the safety net for
        // any future call site that builds the arguments directly.
        let dir = crate::secret::tests::TempSecret::new("cli-both-sources");
        let path = dir.write(TEST_SEED_HEX, 0o600);
        let err = resolve_secret_input(
            Some(secret::Secret::new(TEST_SEED_HEX.to_owned())),
            Some(&path),
            LEGACY_SEED_FLAG,
            SEED_FILE_FLAG,
        )
        .expect_err("both sources must be refused");
        assert!(format!("{err:#}").contains("not both"), "got {err:#}");
    }

    #[test]
    fn a_malformed_seed_never_echoes_its_contents() {
        // A seed file is the one place an operator pastes the wrong thing; the
        // error must not copy it into a log line.
        let bogus = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        let err = parse_seed(bogus).expect_err("non-hex must be refused");
        assert!(
            !format!("{err:#}").contains(bogus),
            "the error must not carry the secret: {err:#}"
        );
        let short = "abcd";
        let err = parse_seed(short).expect_err("a short seed must be refused");
        assert!(
            !format!("{err:#}").contains(short),
            "the error must not carry the secret: {err:#}"
        );
    }
}
