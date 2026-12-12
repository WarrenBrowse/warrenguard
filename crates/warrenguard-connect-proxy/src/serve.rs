//! Serving one CONNECT request over an already-established byte stream.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use warrenguard_server::{SessionTokenAdmitter, TokenAdmission};
use warrenguard_wire::{SESSION_TOKEN_LEN, SessionToken};

use crate::CredentialTunnels;
use crate::head::{
    Authority, ConnectHead, HeadError, MAX_HEAD_BYTES, ProxyCredential, challenge_response,
    established_response, method_not_allowed_response, parse_connect_head, refused_response,
};

/// Bytes read per copy in either direction of a tunnel, as
/// `tokio::io::copy_bidirectional` reads.
const RELAY_CHUNK: usize = 8 * 1024;

/// Opens the upstream connection a CONNECT asked for. Injected so the deployer
/// owns the egress socket (its interface, its bind address, its policy).
pub trait ConnectDialer: Send + Sync {
    /// The upstream stream type this dialer produces.
    type Upstream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Dials `target`, or reports that it will not.
    fn dial(
        &self,
        target: &Authority,
    ) -> impl std::future::Future<Output = std::io::Result<Self::Upstream>> + Send;
}

/// A shared dialer dials like the dialer it shares.
impl<T: ConnectDialer> ConnectDialer for std::sync::Arc<T> {
    type Upstream = T::Upstream;

    fn dial(
        &self,
        target: &Authority,
    ) -> impl std::future::Future<Output = std::io::Result<Self::Upstream>> + Send {
        T::dial(self, target)
    }
}

/// Whether a destination may be dialed at all. Runs BEFORE the credential is
/// examined, so a refused destination costs no token verification and reveals
/// nothing about the credential.
pub trait EgressPolicy: Send + Sync {
    /// `true` when this ingress may open a connection to `target`.
    fn permits(&self, target: &Authority) -> bool;
}

/// Why a request did not become a tunnel. Carries no destination and no
/// credential, so it is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyRefusal {
    /// The head never completed, or was not an acceptable CONNECT.
    Head(HeadError),
    /// The peer closed before sending a complete head.
    Closed,
    /// The peer sent no complete head within the deadline.
    Timeout,
    /// The destination is outside what this ingress will dial.
    EgressDenied,
    /// No credential was presented; the client was challenged.
    Challenged,
    /// A credential was presented and did not verify.
    CredentialRejected,
    /// A credential verified but its serial is already spent elsewhere.
    CredentialSpent,
    /// A credential verified but already holds as many live tunnels as it
    /// may.
    CredentialBusy,
    /// The upstream refused or was unreachable.
    UpstreamUnreachable,
}

/// How one CONNECT ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyOutcome {
    /// The tunnel ran to completion.
    Tunnelled {
        /// Bytes the client sent to the destination.
        to_upstream: u64,
        /// Bytes the destination sent back.
        to_client: u64,
    },
    /// A response was written and the connection is finished.
    Refused(ProxyRefusal),
}

/// Knobs a deployer sets on the ingress.
#[derive(Debug, Clone)]
pub struct ConnectProxyConfig {
    /// How long a peer may take to deliver a complete request head. A browser
    /// sends it immediately; this denies a stalled peer a cheap held slot.
    pub head_deadline: Duration,
    /// How long an open tunnel may carry nothing in either direction before
    /// it is closed. A client that went away without a word would otherwise
    /// leave its upstream socket open until the destination speaks.
    pub idle_timeout: Duration,
    /// The live tunnels of each credential, across every connection served
    /// with this config. The default is a ledger of its own with
    /// [`crate::DEFAULT_MAX_TUNNELS_PER_CREDENTIAL`]; a clone of one value
    /// in two configs makes them count together.
    pub credential_tunnels: CredentialTunnels,
}

impl Default for ConnectProxyConfig {
    fn default() -> Self {
        Self {
            head_deadline: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(600),
            credential_tunnels: CredentialTunnels::default(),
        }
    }
}

/// Serves one CONNECT exchange on `stream`.
///
/// `prefix` is any bytes the caller already read off the stream while deciding
/// this was an HTTP request, so a shared listener can sniff without consuming.
///
/// Order of checks, and why: the head is parsed, then the destination is passed
/// through `policy`, then the credential is verified. Refusing a destination
/// before touching the credential keeps an unusable request from spending a
/// token, and keeps the expensive check behind the cheap one.
///
/// # Errors
/// An I/O error on the client stream. A refusal is not an error: it is reported
/// as [`ProxyOutcome::Refused`] after the matching response has been written.
pub async fn serve_connect<S, D, P, A>(
    mut stream: S,
    prefix: &[u8],
    config: &ConnectProxyConfig,
    policy: &P,
    admitter: &A,
    dialer: &D,
) -> std::io::Result<ProxyOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    D: ConnectDialer,
    P: EgressPolicy,
    A: SessionTokenAdmitter + ?Sized,
{
    let head = match read_head(&mut stream, prefix, config.head_deadline).await? {
        Ok(head) => head,
        Err(refusal) => {
            let response = match refusal {
                ProxyRefusal::Head(HeadError::NotConnect) => method_not_allowed_response(),
                _ => refused_response(),
            };
            // A peer that already vanished cannot be told why.
            let _ = stream.write_all(response).await;
            let _ = stream.flush().await;
            return Ok(ProxyOutcome::Refused(refusal));
        }
    };

    if !policy.permits(&head.target) {
        stream.write_all(refused_response()).await?;
        stream.flush().await?;
        return Ok(ProxyOutcome::Refused(ProxyRefusal::EgressDenied));
    }

    let Some(credential) = head.credential else {
        stream.write_all(challenge_response()).await?;
        stream.flush().await?;
        return Ok(ProxyOutcome::Refused(ProxyRefusal::Challenged));
    };

    let _counted = match admit_credential(admitter, &credential).await {
        TokenAdmission::Admit { serial, .. } => {
            let Some(counted) = config.credential_tunnels.try_open(serial) else {
                stream.write_all(refused_response()).await?;
                stream.flush().await?;
                return Ok(ProxyOutcome::Refused(ProxyRefusal::CredentialBusy));
            };
            counted
        }
        TokenAdmission::Reject => {
            // Challenge rather than refuse: a stale credential is the ordinary
            // case at an epoch boundary, and the client answers a 407 with a
            // fresh one without the user seeing anything.
            stream.write_all(challenge_response()).await?;
            stream.flush().await?;
            return Ok(ProxyOutcome::Refused(ProxyRefusal::CredentialRejected));
        }
        TokenAdmission::Denied | TokenAdmission::SerialInUse => {
            stream.write_all(refused_response()).await?;
            stream.flush().await?;
            return Ok(ProxyOutcome::Refused(ProxyRefusal::CredentialSpent));
        }
    };

    let mut upstream = match dialer.dial(&head.target).await {
        Ok(upstream) => upstream,
        Err(_) => {
            // The reason an upstream refused is the client's destination
            // talking; it is answered generically and never logged here.
            stream.write_all(refused_response()).await?;
            stream.flush().await?;
            return Ok(ProxyOutcome::Refused(ProxyRefusal::UpstreamUnreachable));
        }
    };

    stream.write_all(established_response()).await?;
    stream.flush().await?;

    let (to_upstream, to_client) = relay(&mut stream, &mut upstream, config.idle_timeout).await?;
    Ok(ProxyOutcome::Tunnelled {
        to_upstream,
        to_client,
    })
}

/// Copies both ways until both directions have ended, as
/// `tokio::io::copy_bidirectional` does (an end of stream on one side shuts
/// the other side's write half), and also ends once nothing has crossed in
/// either direction for `idle`. Returns the bytes copied client to upstream
/// and upstream to client.
async fn relay<C, U>(
    client: &mut C,
    upstream: &mut U,
    idle: Duration,
) -> std::io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let started = Instant::now();
    let last_activity = AtomicU64::new(0);
    let touch = || {
        let now = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        last_activity.store(now, Ordering::Relaxed);
    };
    let to_upstream = AtomicU64::new(0);
    let to_client = AtomicU64::new(0);
    let uplink = copy_half(&mut client_read, &mut upstream_write, &to_upstream, &touch);
    let downlink = copy_half(&mut upstream_read, &mut client_write, &to_client, &touch);
    let idle_watch = async {
        loop {
            let last = Duration::from_millis(last_activity.load(Ordering::Relaxed));
            let quiet_until = started + last + idle;
            if Instant::now() >= quiet_until {
                return;
            }
            tokio::time::sleep_until(quiet_until.into()).await;
        }
    };
    tokio::pin!(uplink, downlink, idle_watch);
    let (mut uplink_done, mut downlink_done) = (false, false);
    while !(uplink_done && downlink_done) {
        tokio::select! {
            ended = &mut uplink, if !uplink_done => {
                ended?;
                uplink_done = true;
            }
            ended = &mut downlink, if !downlink_done => {
                ended?;
                downlink_done = true;
            }
            () = &mut idle_watch => break,
        }
    }
    Ok((
        to_upstream.load(Ordering::Relaxed),
        to_client.load(Ordering::Relaxed),
    ))
}

/// One direction of [`relay`]: copies `from` into `to` until `from` ends,
/// then shuts `to` down, counting into `copied` and calling `touch` on every
/// read that carried bytes.
async fn copy_half<R, W>(
    from: &mut R,
    to: &mut W,
    copied: &AtomicU64,
    touch: &impl Fn(),
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_CHUNK];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            to.shutdown().await?;
            return Ok(());
        }
        touch();
        to.write_all(&buf[..n]).await?;
        copied.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// Hands the credential to the admitter under the engine's v7 token type.
///
/// The password half of a Basic credential travels through a browser as a
/// string, so it carries the token base64url-encoded rather than raw. A
/// credential that does not decode to exactly one token is rejected here, before
/// any crypto runs. Shared with the HTTP/3 ingress so one credential shape
/// admits on both dialects.
pub async fn admit_credential<A>(admitter: &A, credential: &ProxyCredential) -> TokenAdmission
where
    A: SessionTokenAdmitter + ?Sized,
{
    let Ok(decoded) = BASE64URL_NOPAD.decode(credential.as_bytes()) else {
        return TokenAdmission::Reject;
    };
    let Ok(bytes) = <[u8; SESSION_TOKEN_LEN]>::try_from(decoded.as_slice()) else {
        return TokenAdmission::Reject;
    };
    let tokens = [SessionToken(bytes)];
    admitter.admit(&tokens).await
}

/// Reads until a complete head has arrived, `deadline` after the call passes, or the peer
/// goes away. The outer result is an I/O failure on the client stream; the inner
/// one separates an acceptable head from a refusal the caller must answer.
async fn read_head<S>(
    stream: &mut S,
    prefix: &[u8],
    deadline: Duration,
) -> std::io::Result<Result<ConnectHead, ProxyRefusal>>
where
    S: AsyncRead + Unpin + Send,
{
    let mut buf = prefix.to_vec();
    // One deadline for the whole head: restarted on every read, it would let
    // a peer that sends a byte now and then hold the slot indefinitely.
    let deadline = tokio::time::Instant::now() + deadline;
    loop {
        match parse_connect_head(&buf) {
            Ok(Some(head)) => return Ok(Ok(head)),
            Ok(None) => {}
            Err(e) => return Ok(Err(ProxyRefusal::Head(e))),
        }
        let mut chunk = [0u8; 1024];
        let read = match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Err(_elapsed) => return Ok(Err(ProxyRefusal::Timeout)),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(0)) => return Ok(Err(ProxyRefusal::Closed)),
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&chunk[..read]);
        if buf.len() > MAX_HEAD_BYTES {
            return Ok(Err(ProxyRefusal::Head(HeadError::TooLarge)));
        }
    }
}
