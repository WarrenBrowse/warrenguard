//! Route admission by anchor through the real exit termination loop, over
//! loopback QUIC with the real HPKE seals: a v7 main session anchors with an
//! uplink datagram, a route session on another exit is admitted on its
//! locator, refused with its sealed code, or ended when its anchor goes; a
//! main session refreshes its lease onto a token of a new epoch and its
//! anchor follows, or is ended when it does not.
//!
//! The policy is a fake control plane holding a real route KEM key: it opens
//! the blobs exactly as the API does, with the exit's own id as the locator's
//! associated data, so a locator sealed for another exit fails for real.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use parking_lot::Mutex;
use quinn::{Connection, Endpoint};
use warrenguard_multihop::{
    ClientSession, ExitId, LeaseRefreshStatus, RouteAnchorSecret, RouteAnchorStatus, RouteBlob,
    RouteKemSecretKey, RouteRejectCode, SealedToApi, WARREN_MH_LEASE_EXPIRED, WARREN_MH_REJECTED,
    WarrenControlMessage, WarrenKemPublicKey, decode_frame, encode_control, encode_frame,
    seal_route_anchor, seal_route_locator, try_decode_control,
};
use warrenguard_multihop_server::ip_pool::IpAllocator;
use warrenguard_multihop_server::multihop::{
    ExitTerminateCtx, MultihopSessionRegistry, SetupSource, derive_x25519_keypair,
    terminate_connection,
};
use warrenguard_server::{
    AnchorVerdict, BoxFuture, RouteAdmission, RouteAdmitter, SessionTokenAdmitter, TokenAdmission,
};
use warrenguard_wire::{SESSION_TOKEN_LEN, SessionToken, WarrenPubkey};

const MAX_ROUTES: u16 = 32;

/// The control plane's anchor table, shared by every exit of a test.
#[derive(Default)]
struct Anchors(Mutex<HashMap<[u8; 32], [u8; 32]>>);

/// A fake control plane for one exit: opens with a real route KEM key of
/// each version.
struct FakeApi {
    key: Arc<RouteKemSecretKey>,
    exit_id: ExitId,
    anchors: Arc<Anchors>,
    route_calls: AtomicUsize,
}

#[cfg(feature = "pq-hpke")]
fn kem_v2() -> warrenguard_multihop::RouteKemSecretKeyV2 {
    warrenguard_multihop::RouteKemSecretKeyV2::derive(&[0x71; 32], 1).expect("kem v2")
}

impl FakeApi {
    fn open_locator(&self, locator: &RouteBlob) -> Option<RouteAnchorSecret> {
        match locator {
            RouteBlob::V1(blob) => self.key.open_locator(blob, &self.exit_id).ok(),
            #[cfg(feature = "pq-hpke")]
            RouteBlob::V2(blob) => kem_v2().open_locator(blob, &self.exit_id).ok(),
            #[cfg(not(feature = "pq-hpke"))]
            RouteBlob::V2(_) => None,
        }
    }

    fn open_anchor(&self, sealed: &RouteBlob, serial: &[u8; 32]) -> Option<RouteAnchorSecret> {
        match sealed {
            RouteBlob::V1(blob) => self.key.open_anchor(blob, serial).ok(),
            #[cfg(feature = "pq-hpke")]
            RouteBlob::V2(blob) => kem_v2().open_anchor(blob, serial).ok(),
            #[cfg(not(feature = "pq-hpke"))]
            RouteBlob::V2(_) => None,
        }
    }
}

impl RouteAdmitter for FakeApi {
    fn admit_route<'a>(&'a self, locator: &'a RouteBlob) -> BoxFuture<'a, RouteAdmission> {
        Box::pin(async move {
            self.route_calls.fetch_add(1, Ordering::AcqRel);
            let Some(secret) = self.open_locator(locator) else {
                return RouteAdmission::Refuse(RouteRejectCode::Unspecified);
            };
            let a = secret.anchor_ref();
            if self.anchors.0.lock().contains_key(a.as_bytes()) {
                RouteAdmission::Admit {
                    route_serial: a.route_serial(&self.exit_id),
                }
            } else {
                RouteAdmission::Refuse(RouteRejectCode::AnchorUnknown)
            }
        })
    }

    fn anchor<'a>(
        &'a self,
        lease_serial: &'a [u8; 32],
        sealed_anchor: &'a RouteBlob,
    ) -> BoxFuture<'a, AnchorVerdict> {
        Box::pin(async move {
            match self.open_anchor(sealed_anchor, lease_serial) {
                Some(secret) => {
                    self.anchors
                        .0
                        .lock()
                        .insert(*secret.anchor_ref().as_bytes(), *lease_serial);
                    AnchorVerdict {
                        status: RouteAnchorStatus::Bound,
                        max_routes: MAX_ROUTES,
                    }
                }
                None => AnchorVerdict::status(RouteAnchorStatus::Refused),
            }
        })
    }
}

/// Admits any token on the serial of its first 32 bytes.
struct FakeTokens;

impl SessionTokenAdmitter for FakeTokens {
    fn admit<'a>(&'a self, tokens: &'a [SessionToken]) -> BoxFuture<'a, TokenAdmission> {
        Box::pin(async move {
            let mut serial = [0u8; 32];
            serial.copy_from_slice(&tokens[0].0[..32]);
            TokenAdmission::Admit { serial, rate: None }
        })
    }

    fn renew_live<'a>(&'a self, _: &'a [[u8; 32]]) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

struct Exit {
    addr: std::net::SocketAddr,
    sni: String,
    exit_id: ExitId,
    exit_pub: WarrenKemPublicKey,
    registry: Arc<MultihopSessionRegistry>,
    api: Option<Arc<FakeApi>>,
    _endpoint: Endpoint,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for Exit {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn spawn_exit(
    seed: u8,
    kem: &Arc<RouteKemSecretKey>,
    anchors: &Arc<Anchors>,
    with_policy: bool,
) -> Exit {
    spawn_exit_with_allowlist(seed, kem, anchors, with_policy, None)
}

fn spawn_exit_with_allowlist(
    seed: u8,
    kem: &Arc<RouteKemSecretKey>,
    anchors: &Arc<Anchors>,
    with_policy: bool,
    allowlist: Option<warrenguard_server::AllowlistHandle>,
) -> Exit {
    let exit_key = SigningKey::from_bytes(&[seed; 32]);
    let (privkey, exit_pub) = derive_x25519_keypair(&[seed; 32]).expect("x25519 keypair");
    let exit_id = ExitId::from_bytes([seed; 16]);
    let registry = MultihopSessionRegistry::new();
    let api = with_policy.then(|| {
        Arc::new(FakeApi {
            key: Arc::clone(kem),
            exit_id,
            anchors: Arc::clone(anchors),
            route_calls: AtomicUsize::new(0),
        })
    });
    let pool = Arc::new(Mutex::new(
        IpAllocator::new(Ipv4Addr::new(10, 66, 0, 0), 24, Ipv4Addr::new(10, 66, 0, 1))
            .expect("pool"),
    ));
    let ctx = ExitTerminateCtx::new(
        privkey,
        exit_id,
        warrenguard_transport_core::FakeTun::new(),
        None,
        None,
        pool,
        None,
        allowlist,
    )
    .with_session_registry(Arc::clone(&registry))
    .with_token_admitter(Some(Arc::new(FakeTokens)))
    .with_route_admitter(api.clone().map(|a| a as Arc<dyn RouteAdmitter>));
    let provider = warrenguard_tls::default_crypto_provider();
    let server_cfg =
        warrenguard_tls::make_server_config(&exit_key, provider, &[warrenguard_config::ALPN_H3])
            .expect("server config");
    let endpoint =
        Endpoint::server(server_cfg, (Ipv4Addr::LOCALHOST, 0).into()).expect("server binds");
    let addr = endpoint.local_addr().expect("addr");
    let listen = endpoint.clone();
    let accept = tokio::spawn(async move {
        while let Some(incoming) = listen.accept().await {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    terminate_connection(conn, SetupSource::AcceptFromConn, ctx).await;
                }
            });
        }
    });
    Exit {
        addr,
        sni: warrenguard_tls::name::encode(WarrenPubkey::from_bytes(
            *exit_key.verifying_key().as_bytes(),
        )),
        exit_id,
        exit_pub,
        registry,
        api,
        _endpoint: endpoint,
        accept,
    }
}

/// One client connection with its HPKE session and its next uplink seq.
struct Client {
    _endpoint: Endpoint,
    conn: Connection,
    session: ClientSession,
    seq: u64,
}

impl Client {
    async fn dial(exit: &Exit) -> Self {
        let provider = warrenguard_tls::default_crypto_provider();
        let cfg = warrenguard_tls::make_client_config(provider, &[warrenguard_config::ALPN_H3])
            .expect("client config");
        let mut endpoint = Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client binds");
        endpoint.set_default_client_config(cfg);
        let conn = endpoint
            .connect(exit.addr, &exit.sni)
            .expect("connect")
            .await
            .expect("handshake");
        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let session = ClientSession::new(&exit.exit_pub, exit.exit_id, &mut rng).expect("hpke");
        Self {
            _endpoint: endpoint,
            conn,
            session,
            seq: 0,
        }
    }

    /// The setup-stream round trip; returns the sealed reply, if any, and
    /// the raw setup frame (for replays).
    async fn setup(
        &mut self,
        request: &WarrenControlMessage,
    ) -> (Option<WarrenControlMessage>, Vec<u8>) {
        let plaintext = encode_control(request).expect("encode");
        let frame = self.session.seal(&plaintext, 0, self.seq).expect("seal");
        self.seq += 1;
        let bytes = encode_frame(&frame).expect("frame");
        (
            setup_with_bytes(&self.conn, &self.session, &bytes).await,
            bytes,
        )
    }

    fn send_control(&mut self, msg: &WarrenControlMessage) {
        let plaintext = encode_control(msg).expect("encode");
        let frame = self.session.seal(&plaintext, 0, self.seq).expect("seal");
        self.seq += 1;
        self.conn
            .send_datagram(encode_frame(&frame).expect("frame").into())
            .expect("datagram");
    }

    /// The next downlink control datagram, skipping anything else.
    async fn next_control(&self) -> Option<WarrenControlMessage> {
        let read = async {
            loop {
                let datagram = self.conn.read_datagram().await.ok()?;
                let Ok(frame) = decode_frame(&datagram) else {
                    continue;
                };
                let Ok(plaintext) = self.session.open_response(&frame) else {
                    continue;
                };
                if let Ok(Some(msg)) = try_decode_control(&plaintext) {
                    return Some(msg);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .ok()
            .flatten()
    }

    async fn closed_with(&self) -> Option<quinn::ConnectionError> {
        tokio::time::timeout(Duration::from_secs(5), self.conn.closed())
            .await
            .ok()
    }
}

async fn setup_with_bytes(
    conn: &Connection,
    session: &ClientSession,
    bytes: &[u8],
) -> Option<WarrenControlMessage> {
    let (mut send, mut recv) = conn.open_bi().await.ok()?;
    send.write_all(bytes).await.ok()?;
    let _ = send.finish();
    let reply = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(64 * 1024))
        .await
        .ok()?
        .ok()?;
    let frame = decode_frame(&reply).ok()?;
    try_decode_control(&session.open_response(&frame).ok()?).ok()?
}

fn token(fill: u8) -> SessionToken {
    SessionToken([fill; SESSION_TOKEN_LEN])
}

fn v7_request(fill: u8) -> WarrenControlMessage {
    WarrenControlMessage::IpRequestV7 {
        prefer_ipv4: None,
        wants_ipv6: false,
        session_tokens: vec![token(fill)],
        wants_daita: false,
    }
}

fn route_request(locator: SealedToApi) -> WarrenControlMessage {
    WarrenControlMessage::IpRequestRoute {
        prefer_ipv4: None,
        wants_ipv6: false,
        route_locator: locator,
        wants_daita: false,
    }
}

fn kem() -> Arc<RouteKemSecretKey> {
    Arc::new(RouteKemSecretKey::derive(&[0x71; 32], 1).expect("kem"))
}

/// Dial `main` with a v7 token of `fill` and anchor `secret` on it.
async fn anchored_main(
    main: &Exit,
    kem: &RouteKemSecretKey,
    secret: &RouteAnchorSecret,
    fill: u8,
) -> Client {
    let mut client = Client::dial(main).await;
    let (reply, _) = client.setup(&v7_request(fill)).await;
    assert!(
        matches!(reply, Some(WarrenControlMessage::IpAssign { .. })),
        "{reply:?}"
    );
    let serial = [fill; 32];
    let sealed = seal_route_anchor(kem.public_key(), secret, &serial).expect("seal");
    client.send_control(&WarrenControlMessage::RouteAnchorRequest {
        sealed_anchor: sealed,
        session_token: None,
    });
    assert_eq!(
        client.next_control().await,
        Some(WarrenControlMessage::RouteAnchorAck {
            status: RouteAnchorStatus::Bound.code(),
            max_routes: MAX_ROUTES,
        }),
        "the main exit forwards the anchor and acks bound"
    );
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_main_session_anchors_and_a_route_on_another_exit_is_admitted() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let main = spawn_exit(0x21, &kem, &anchors, true);
    let route_exit = spawn_exit(0x22, &kem, &anchors, true);
    let secret = RouteAnchorSecret::generate();
    let _main = anchored_main(&main, &kem, &secret, 0xA1).await;
    assert_eq!(main.registry.live_anchor_serials(), vec![[0xA1; 32]]);

    let mut route = Client::dial(&route_exit).await;
    let locator = seal_route_locator(kem.public_key(), &secret, &route_exit.exit_id).expect("seal");
    let (reply, _) = route.setup(&route_request(locator)).await;
    assert!(
        matches!(reply, Some(WarrenControlMessage::IpAssign { .. })),
        "an anchored device's route is admitted without a token: {reply:?}"
    );
    let r = *secret
        .anchor_ref()
        .route_serial(&route_exit.exit_id)
        .as_bytes();
    assert_eq!(route_exit.registry.live_route_serials(), vec![r]);
    assert!(route_exit.registry.live_token_serials().is_empty());
    assert_eq!(
        route_exit.registry.route_locator(&r),
        Some(RouteBlob::V1(locator))
    );
    assert!(
        route.closed_with().await.is_none(),
        "the admitted route stays up"
    );
}

/// Route admission `v2` end to end over real QUIC connections: the anchor
/// travels in parts on the main session's datagrams, the locator rides the
/// setup stream, and the control plane opens both with its X-Wing key.
#[cfg(feature = "pq-hpke")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_v2_anchor_in_parts_and_a_v2_locator_admit_a_route() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let main = spawn_exit(0x31, &kem, &anchors, true);
    let route_exit = spawn_exit(0x32, &kem, &anchors, true);
    let kem_v2 = kem_v2();
    let secret = RouteAnchorSecret::generate();

    let mut client = Client::dial(&main).await;
    let (reply, _) = client.setup(&v7_request(0xC1)).await;
    assert!(
        matches!(reply, Some(WarrenControlMessage::IpAssign { .. })),
        "{reply:?}"
    );
    let request = warrenguard_multihop::RouteAnchorRequestV2 {
        sealed_anchor: warrenguard_multihop::seal_route_anchor_v2(
            kem_v2.public_key(),
            &secret,
            &[0xC1; 32],
        )
        .expect("seal"),
        session_token: None,
    };
    for part in request.to_parts(1).expect("parts") {
        client.send_control(&part);
    }
    assert_eq!(
        client.next_control().await,
        Some(WarrenControlMessage::RouteAnchorAck {
            status: RouteAnchorStatus::Bound.code(),
            max_routes: MAX_ROUTES,
        }),
        "the main exit reassembles the v2 anchor and acks bound"
    );

    let mut route = Client::dial(&route_exit).await;
    let locator = warrenguard_multihop::seal_route_locator_v2(
        kem_v2.public_key(),
        &secret,
        &route_exit.exit_id,
    )
    .expect("seal");
    let (reply, _) = route
        .setup(&WarrenControlMessage::IpRequestRouteV2Dated {
            prefer_ipv4: None,
            wants_ipv6: false,
            route_locator: locator.clone(),
            wants_daita: false,
            client_unix_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs(),
        })
        .await;
    assert!(
        matches!(reply, Some(WarrenControlMessage::IpAssign { .. })),
        "a v2 locator of an anchored device is admitted: {reply:?}"
    );
    let r = *secret
        .anchor_ref()
        .route_serial(&route_exit.exit_id)
        .as_bytes();
    assert_eq!(
        route_exit.registry.route_locator(&r),
        Some(RouteBlob::V2(locator)),
        "the v2 locator is retained whole for renewal"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_route_with_no_live_anchor_is_refused_with_its_sealed_code() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let route_exit = spawn_exit(0x23, &kem, &anchors, true);
    let secret = RouteAnchorSecret::generate();
    let mut route = Client::dial(&route_exit).await;
    let locator = seal_route_locator(kem.public_key(), &secret, &route_exit.exit_id).expect("seal");
    let (reply, _) = route.setup(&route_request(locator)).await;
    assert_eq!(
        reply,
        Some(WarrenControlMessage::RouteRejected {
            reason_code: RouteRejectCode::AnchorUnknown.code()
        })
    );
    match route.closed_with().await {
        Some(quinn::ConnectionError::ApplicationClosed(close)) => {
            assert_eq!(close.error_code.into_inner(), u64::from(WARREN_MH_REJECTED));
            assert!(
                close.reason.is_empty(),
                "the relay sees the one opaque close"
            );
        }
        other => panic!("a refused route must be closed with the policy code, got {other:?}"),
    }
    assert!(route_exit.registry.live_route_serials().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exit_without_a_route_policy_does_not_offer_routes() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let exit = spawn_exit(0x24, &kem, &anchors, false);
    let secret = RouteAnchorSecret::generate();
    let mut route = Client::dial(&exit).await;
    let locator = seal_route_locator(kem.public_key(), &secret, &exit.exit_id).expect("seal");
    let (reply, _) = route.setup(&route_request(locator)).await;
    assert_eq!(
        reply,
        Some(WarrenControlMessage::RouteRejected {
            reason_code: RouteRejectCode::NotOffered.code()
        })
    );

    // And its main sessions are told they cannot anchor.
    let mut main = Client::dial(&exit).await;
    main.setup(&v7_request(0xB1)).await;
    let sealed = seal_route_anchor(kem.public_key(), &secret, &[0xB1; 32]).expect("seal");
    main.send_control(&WarrenControlMessage::RouteAnchorRequest {
        sealed_anchor: sealed,
        session_token: None,
    });
    assert_eq!(
        main.next_control().await,
        Some(WarrenControlMessage::RouteAnchorAck {
            status: RouteAnchorStatus::NotEligible.code(),
            max_routes: 0,
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locator_sealed_for_another_exit_is_refused() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let main = spawn_exit(0x25, &kem, &anchors, true);
    let route_exit = spawn_exit(0x26, &kem, &anchors, true);
    let secret = RouteAnchorSecret::generate();
    let _main = anchored_main(&main, &kem, &secret, 0xA5).await;
    // Sealed for the main exit, presented to the route exit: a confused
    // deputy the associated data stops.
    let locator = seal_route_locator(kem.public_key(), &secret, &main.exit_id).expect("seal");
    let mut route = Client::dial(&route_exit).await;
    let (reply, _) = route.setup(&route_request(locator)).await;
    assert_eq!(
        reply,
        Some(WarrenControlMessage::RouteRejected {
            reason_code: RouteRejectCode::Unspecified.code()
        })
    );
    assert!(route_exit.registry.live_route_serials().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_route_whose_anchor_is_gone_is_told_then_closed() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let main = spawn_exit(0x27, &kem, &anchors, true);
    let route_exit = spawn_exit(0x28, &kem, &anchors, true);
    let secret = RouteAnchorSecret::generate();
    let _main = anchored_main(&main, &kem, &secret, 0xA7).await;
    let mut route = Client::dial(&route_exit).await;
    let locator = seal_route_locator(kem.public_key(), &secret, &route_exit.exit_id).expect("seal");
    route.setup(&route_request(locator)).await;
    let r = *secret
        .anchor_ref()
        .route_serial(&route_exit.exit_id)
        .as_bytes();
    let ended = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&ended);
    route_exit
        .registry
        .set_route_session_end_observer(Box::new(move |serial| sink.lock().push(serial)));

    // The deployer's renewal learned the anchor is gone.
    assert_eq!(
        route_exit
            .registry
            .end_route(&r, warrenguard_multihop::RouteEndReason::AnchorGone),
        1
    );
    assert_eq!(
        route.next_control().await,
        Some(WarrenControlMessage::RouteEnded {
            reason_code: warrenguard_multihop::RouteEndReason::AnchorGone.code()
        }),
        "the client learns why before the close"
    );
    assert!(
        route.closed_with().await.is_some(),
        "then the route is closed"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while ended.lock().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the route end reaches the observer");
    assert_eq!(*ended.lock(), vec![r]);
    assert!(route_exit.registry.live_route_serials().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_route_setup_is_not_admitted_twice() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let main = spawn_exit(0x29, &kem, &anchors, true);
    let route_exit = spawn_exit(0x2A, &kem, &anchors, true);
    let secret = RouteAnchorSecret::generate();
    let _main = anchored_main(&main, &kem, &secret, 0xA9).await;
    let mut route = Client::dial(&route_exit).await;
    let locator = seal_route_locator(kem.public_key(), &secret, &route_exit.exit_id).expect("seal");
    let (reply, frame) = route.setup(&route_request(locator)).await;
    assert!(matches!(reply, Some(WarrenControlMessage::IpAssign { .. })));

    // A relay replays the captured setup frame on a fresh connection.
    let replay = Client::dial(&route_exit).await;
    let replayed = setup_with_bytes(&replay.conn, &route.session, &frame).await;
    assert!(
        replayed.is_none(),
        "a replayed setup gets no answer: {replayed:?}"
    );
    let api = route_exit.api.as_ref().expect("policy");
    assert_eq!(
        api.route_calls.load(Ordering::Acquire),
        1,
        "the anti-replay window stops the replay before the policy"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_anchor_rehomes_when_the_main_session_moves_and_routes_keep_admitting() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let first_main = spawn_exit(0x2B, &kem, &anchors, true);
    let second_main = spawn_exit(0x2C, &kem, &anchors, true);
    let route_exit = spawn_exit(0x2D, &kem, &anchors, true);
    let secret = RouteAnchorSecret::generate();
    let main = anchored_main(&first_main, &kem, &secret, 0xAB).await;
    let mut route = Client::dial(&route_exit).await;
    let locator = seal_route_locator(kem.public_key(), &secret, &route_exit.exit_id).expect("seal");
    route.setup(&route_request(locator)).await;

    // The main session migrates: a new setup on another exit, another
    // serial, the same secret.
    main.conn.close(quinn::VarInt::from_u32(0), b"migrated");
    let _moved = anchored_main(&second_main, &kem, &secret, 0xAC).await;
    assert_eq!(
        anchors.0.lock().get(secret.anchor_ref().as_bytes()),
        Some(&[0xAC; 32]),
        "the anchor now hangs on the new main session"
    );
    assert_eq!(second_main.registry.live_anchor_serials(), vec![[0xAC; 32]]);

    // A route redial after the move is admitted on a fresh locator.
    let mut redial = Client::dial(&route_exit).await;
    let fresh = seal_route_locator(kem.public_key(), &secret, &route_exit.exit_id).expect("seal");
    assert_ne!(fresh, locator, "every dial carries a fresh locator");
    let (reply, _) = redial.setup(&route_request(fresh)).await;
    assert!(matches!(reply, Some(WarrenControlMessage::IpAssign { .. })));
    assert_eq!(
        route_exit.registry.live_route_session_count(),
        1,
        "one route per (anchor, exit)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_session_is_never_eligible_to_anchor() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let exit = spawn_exit(0x2E, &kem, &anchors, true);
    let mut wallet = Client::dial(&exit).await;
    let (reply, _) = wallet
        .setup(&WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: Some([0x5A; 32]),
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .await;
    assert!(matches!(reply, Some(WarrenControlMessage::IpAssign { .. })));
    let secret = RouteAnchorSecret::generate();
    let sealed = seal_route_anchor(kem.public_key(), &secret, &[0x5A; 32]).expect("seal");
    wallet.send_control(&WarrenControlMessage::RouteAnchorRequest {
        sealed_anchor: sealed,
        session_token: None,
    });
    assert_eq!(
        wallet.next_control().await,
        Some(WarrenControlMessage::RouteAnchorAck {
            status: RouteAnchorStatus::NotEligible.code(),
            max_routes: 0,
        }),
        "anchoring a wallet session would join a pubkey to its route exits"
    );
    assert!(anchors.0.lock().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_main_session_refreshes_its_lease_when_due_and_its_anchor_follows_the_new_serial() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let main_exit = spawn_exit(0x30, &kem, &anchors, true);
    let route_exit = spawn_exit(0x31, &kem, &anchors, true);
    let secret = RouteAnchorSecret::generate();
    let mut main = anchored_main(&main_exit, &kem, &secret, 0xB0).await;
    let mut route = Client::dial(&route_exit).await;
    let locator = seal_route_locator(kem.public_key(), &secret, &route_exit.exit_id).expect("seal");
    route.setup(&route_request(locator)).await;

    main.send_control(&WarrenControlMessage::LeaseRefresh {
        session_token: None,
    });
    assert_eq!(
        main.next_control().await,
        Some(WarrenControlMessage::LeaseRefreshAck {
            status: LeaseRefreshStatus::Registered.code()
        }),
        "the exit notes that this client refreshes"
    );

    // The deployer's renewal found the lease of a past epoch.
    let stale = main_exit.registry.lease_refresh_due(&[[0xB0; 32]], 1)[0]
        .expect("a live session holds that lease");
    assert!(stale.capable);
    assert_eq!(
        main.next_control().await,
        Some(WarrenControlMessage::LeaseRefreshAck {
            status: LeaseRefreshStatus::Due.code()
        })
    );
    main.send_control(&WarrenControlMessage::LeaseRefresh {
        session_token: Some(Box::new(token(0xB1))),
    });
    assert_eq!(
        main.next_control().await,
        Some(WarrenControlMessage::LeaseRefreshAck {
            status: LeaseRefreshStatus::Refreshed.code()
        })
    );
    assert_eq!(main_exit.registry.live_token_serials(), vec![[0xB1; 32]]);

    // The client re-homes its anchor on the new serial, with no token (past
    // the exit's per-session interval between two anchor calls, which in
    // production is hours).
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    let sealed = seal_route_anchor(kem.public_key(), &secret, &[0xB1; 32]).expect("seal");
    main.send_control(&WarrenControlMessage::RouteAnchorRequest {
        sealed_anchor: sealed,
        session_token: None,
    });
    assert_eq!(
        main.next_control().await,
        Some(WarrenControlMessage::RouteAnchorAck {
            status: RouteAnchorStatus::Bound.code(),
            max_routes: MAX_ROUTES,
        })
    );
    assert_eq!(
        anchors.0.lock().get(secret.anchor_ref().as_bytes()),
        Some(&[0xB1; 32]),
        "the anchor hangs on the refreshed lease"
    );
    assert_eq!(main_exit.registry.live_anchor_serials(), vec![[0xB1; 32]]);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), route.conn.closed())
            .await
            .is_err(),
        "the route was never touched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_whose_lease_expired_is_told_then_closed_with_the_lease_code() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    // No route policy: refreshing a lease does not depend on route admission.
    let exit = spawn_exit(0x32, &kem, &anchors, false);
    let mut main = Client::dial(&exit).await;
    main.setup(&v7_request(0xB2)).await;
    main.send_control(&WarrenControlMessage::LeaseRefresh {
        session_token: None,
    });
    assert_eq!(
        main.next_control().await,
        Some(WarrenControlMessage::LeaseRefreshAck {
            status: LeaseRefreshStatus::Registered.code()
        })
    );

    assert_eq!(exit.registry.end_expired_leases(&[[0xB2; 32]]), vec![1]);
    assert_eq!(
        main.next_control().await,
        Some(WarrenControlMessage::LeaseRefreshAck {
            status: LeaseRefreshStatus::Expired.code()
        }),
        "the client learns why before the close"
    );
    match main.closed_with().await {
        Some(quinn::ConnectionError::ApplicationClosed(close)) => {
            assert_eq!(
                close.error_code.into_inner(),
                u64::from(WARREN_MH_LEASE_EXPIRED),
                "an operational close the client redials after, never the policy close"
            );
        }
        other => panic!("an expired session must be closed with the lease code, got {other:?}"),
    }
}

/// The wallet arm's allowlist plays no part in a token or a route setup, so
/// an exit whose allowlist has never synced (a reboot while the roster route
/// is down) must not hold those setups for the wallet arm's first-sync grace:
/// the client gives the whole setup about 6 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_setup_is_not_held_for_an_allowlist_that_never_synced() {
    let (kem, anchors) = (kem(), Arc::new(Anchors::default()));
    let (never_synced, _changes) = warrenguard_server::AllowlistHandle::new();
    let exit = spawn_exit_with_allowlist(0x31, &kem, &anchors, false, Some(never_synced));
    let mut client = Client::dial(&exit).await;

    let started = std::time::Instant::now();
    let (reply, _) = client.setup(&v7_request(0xB1)).await;

    assert!(
        matches!(reply, Some(WarrenControlMessage::IpAssign { .. })),
        "a token setup is answered without waiting on the wallet roster: {reply:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a token setup waited {:?} on the wallet arm's first-sync grace",
        started.elapsed()
    );
}
