//! The mapping exchanges can leave through a caller-supplied transport
//! instead of a kernel socket: a deployer that injects them into its
//! tunnel itself (so the request's UDP source port is the mapped port)
//! gets the same request, retry and refresh behaviour as the socket path.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};
use warrenguard_natpmp_client::{
    BoxFuture, ForwardProtos, GatewayFlow, GatewayTransport, MappingSpec, NatPmpEvent,
    RELEASE_RETRY_ATTEMPTS, RELEASE_RETRY_BUDGET, RefreshLoopHandle, request_map_via,
    spawn_refresh_loop_via,
};
use warrenguard_natpmp_protocol::{
    MapProto, Request, Response, ResultCode, credential_trailer, parse_request, serialize_response,
};

/// One datagram a flow sent, with the internal port the flow was opened for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    opened_for: u16,
    datagram: Vec<u8>,
}

/// A gateway in memory: answers every Map with a grant of `external_port`
/// for `lifetime_secs`, and records what each flow sent.
#[derive(Clone)]
struct ScriptedGateway {
    sent: Arc<Mutex<Vec<Sent>>>,
    external_port: u16,
    lifetime_secs: u32,
    /// Attempts swallowed before the gateway starts answering.
    drop_first: Arc<Mutex<u32>>,
    /// The gateway's epoch; every grant hands out `external_port + epoch`.
    epoch: Arc<Mutex<u64>>,
    /// Moves the epoch once, right after the first grant, like an exit
    /// change landing between the two legs of a pair.
    bump_epoch_after_first_grant: Arc<Mutex<bool>>,
}

impl ScriptedGateway {
    fn new(external_port: u16, lifetime_secs: u32) -> Self {
        Self {
            sent: Arc::default(),
            external_port,
            lifetime_secs,
            drop_first: Arc::default(),
            epoch: Arc::default(),
            bump_epoch_after_first_grant: Arc::default(),
        }
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent.lock().clone()
    }
}

struct ScriptedFlow {
    gateway: ScriptedGateway,
    opened_for: u16,
    pending: Option<Vec<u8>>,
}

impl GatewayTransport for ScriptedGateway {
    fn open(&self, internal_port: u16) -> BoxFuture<'_, std::io::Result<Box<dyn GatewayFlow>>> {
        let flow: Box<dyn GatewayFlow> = Box::new(ScriptedFlow {
            gateway: self.clone(),
            opened_for: internal_port,
            pending: None,
        });
        Box::pin(async move { Ok(flow) })
    }

    fn epoch(&self) -> u64 {
        *self.epoch.lock()
    }
}

impl GatewayFlow for ScriptedFlow {
    fn send<'a>(&'a mut self, datagram: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            self.gateway.sent.lock().push(Sent {
                opened_for: self.opened_for,
                datagram: datagram.to_vec(),
            });
            {
                let mut drop_first = self.gateway.drop_first.lock();
                if *drop_first > 0 {
                    *drop_first -= 1;
                    return Ok(());
                }
            }
            let Ok(Request::Map {
                proto,
                internal_port,
                lifetime_secs,
                ..
            }) = parse_request(datagram)
            else {
                return Ok(());
            };
            let granted = if lifetime_secs == 0 {
                0
            } else {
                self.gateway.lifetime_secs
            };
            let epoch = *self.gateway.epoch.lock();
            let offset = u16::try_from(epoch).expect("small epoch");
            self.pending = Some(serialize_response(&Response::Map {
                proto,
                result_code: ResultCode::Success,
                epoch_secs: 100,
                internal_port,
                external_port: self.gateway.external_port + offset,
                lifetime_secs: granted,
                rate_limit: None,
            }));
            if granted != 0 {
                let mut bump = self.gateway.bump_epoch_after_first_grant.lock();
                if *bump {
                    *bump = false;
                    *self.gateway.epoch.lock() += 1;
                }
            }
            Ok(())
        })
    }

    fn recv<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            match self.pending.take() {
                Some(reply) => {
                    buf[..reply.len()].copy_from_slice(&reply);
                    Ok(reply.len())
                }
                None => std::future::pending().await,
            }
        })
    }
}

fn map_of(datagram: &[u8]) -> Request {
    parse_request(datagram).expect("the flow carried a well-formed NAT-PMP request")
}

/// The deletes (lifetime 0) the gateway was sent.
fn deletes(gateway: &ScriptedGateway) -> usize {
    gateway
        .sent()
        .iter()
        .filter(|s| {
            matches!(
                map_of(&s.datagram),
                Request::Map {
                    lifetime_secs: 0,
                    ..
                }
            )
        })
        .count()
}

/// A UDP mapping of `port` on `gateway`, once it is granted; the gateway
/// then loses the next `lose` datagrams.
async fn mapped(gateway: &ScriptedGateway, port: u16, lose: u32) -> RefreshLoopHandle {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let handle = spawn_refresh_loop_via(
        MappingSpec::new(ForwardProtos::Udp, port, 300),
        Arc::new(gateway.clone()),
        tx,
    );
    assert!(matches!(rx.recv().await, Some(NatPmpEvent::Mapped { .. })));
    *gateway.drop_first.lock() = lose;
    handle
}

// A mapping released while the tunnel stays up: the first delete is lost,
// the next is answered, and the mapping is gone a quarter of a second
// later instead of at the end of its life.
#[tokio::test(start_paused = true)]
async fn a_lost_delete_made_while_the_tunnel_stays_up_is_sent_again() {
    let gateway = ScriptedGateway::new(50_011, 300);
    let mut handle = mapped(&gateway, 47_011, 1).await;
    let started = tokio::time::Instant::now();

    assert!(
        handle.release_confirmed().await,
        "the second delete is answered"
    );

    assert_eq!(deletes(&gateway), 2);
    assert!(
        started.elapsed() <= Duration::from_millis(260),
        "sent again once the first attempt's 250 ms window closed: {:?}",
        started.elapsed()
    );
}

// Every delete lost: the attempts stop at their bound, about 2 s in, and the
// mapping's own short life ends it.
#[tokio::test(start_paused = true)]
async fn deletes_made_while_the_tunnel_stays_up_stop_at_their_bound() {
    let gateway = ScriptedGateway::new(50_012, 300);
    let mut handle = mapped(&gateway, 47_012, u32::MAX).await;
    let started = tokio::time::Instant::now();

    assert!(!handle.release_confirmed().await, "nothing answered");

    assert_eq!(deletes(&gateway), 1 + RELEASE_RETRY_ATTEMPTS as usize);
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(1750)
            && took <= Duration::from_millis(250) + RELEASE_RETRY_BUDGET,
        "{took:?}"
    );
}

// The exit changed after the first delete went unanswered: a resend would
// reach the new exit, which never held this mapping, so none is sent.
#[tokio::test(start_paused = true)]
async fn no_delete_is_sent_again_to_another_exit() {
    let gateway = ScriptedGateway::new(50_014, 300);
    let mut handle = mapped(&gateway, 47_014, u32::MAX).await;

    assert!(!handle.release().await, "unanswered");
    *gateway.epoch.lock() += 1;
    let started = tokio::time::Instant::now();
    assert!(!handle.confirm_release().await);

    assert_eq!(deletes(&gateway), 1, "nothing sent to the new exit");
    assert_eq!(started.elapsed(), Duration::ZERO);
}

// A teardown's release keeps its single attempt.
#[tokio::test(start_paused = true)]
async fn a_teardown_release_sends_one_delete() {
    let gateway = ScriptedGateway::new(50_013, 300);
    let mut handle = mapped(&gateway, 47_013, u32::MAX).await;
    let started = tokio::time::Instant::now();

    assert!(!handle.release().await, "unanswered");

    assert_eq!(deletes(&gateway), 1);
    assert!(started.elapsed() <= Duration::from_millis(260));
}

#[tokio::test]
async fn a_request_leaves_through_the_transport_opened_for_its_internal_port_with_the_trailer() {
    let gateway = ScriptedGateway::new(50_001, 3600);

    let mapping = request_map_via(
        &gateway,
        MapProto::Udp,
        47_001,
        0,
        3600,
        3,
        Some(b"entitlement".as_slice()),
    )
    .await
    .expect("the scripted gateway grants the mapping");

    assert_eq!(mapping.external_port, 50_001);
    let sent = gateway.sent();
    assert_eq!(sent.len(), 1, "one answered attempt is one datagram");
    assert_eq!(
        sent[0].opened_for, 47_001,
        "the flow must be opened for the mapped port: an injecting transport sends from it"
    );
    assert_eq!(
        credential_trailer(&sent[0].datagram),
        Some(b"entitlement".as_slice()),
        "the credential must ride the request on the injected path too"
    );
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_attempt_is_resent_on_the_same_flow() {
    let gateway = ScriptedGateway::new(50_002, 3600);
    *gateway.drop_first.lock() = 2;

    let mapping = request_map_via(&gateway, MapProto::Udp, 47_002, 0, 3600, 5, None)
        .await
        .expect("the third attempt is answered");

    assert_eq!(mapping.external_port, 50_002);
    let sent = gateway.sent();
    assert_eq!(
        sent.len(),
        3,
        "RFC 6886 retransmission: same request, three attempts"
    );
    assert!(
        sent.iter().all(|s| s.datagram == sent[0].datagram),
        "a retransmission repeats the identical request"
    );
}

#[tokio::test(start_paused = true)]
async fn the_refresh_loop_maps_renews_and_releases_through_the_transport() {
    let gateway = ScriptedGateway::new(50_003, 60);
    let (tx, mut rx) = mpsc::unbounded_channel();

    let mut handle = spawn_refresh_loop_via(
        MappingSpec::new(ForwardProtos::Udp, 47_003, 60),
        Arc::new(gateway.clone()),
        tx,
    );

    assert!(matches!(
        rx.recv().await,
        Some(NatPmpEvent::Mapped {
            external_port: 50_003,
            ..
        })
    ));
    // Half the granted lifetime later, the renewal goes the same way.
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(matches!(
        rx.recv().await,
        Some(NatPmpEvent::Renewed {
            external_port: 50_003,
            ..
        })
    ));

    let (done_tx, done_rx) = oneshot::channel();
    tokio::spawn(async move {
        handle.release().await;
        let _ = done_tx.send(());
    });
    done_rx.await.expect("release completes");

    let sent = gateway.sent();
    assert!(
        sent.iter().all(|s| s.opened_for == 47_003),
        "map, renewal and release must all leave from the mapped port"
    );
    let lifetimes: Vec<u32> = sent
        .iter()
        .map(|s| match map_of(&s.datagram) {
            Request::Map { lifetime_secs, .. } => lifetime_secs,
            Request::ExternalAddress => u32::MAX,
        })
        .collect();
    assert_eq!(
        lifetimes,
        vec![60, 60, 0],
        "map, renewal, then the RFC 6886 delete (lifetime 0), all on the injected path"
    );
}

#[tokio::test(start_paused = true)]
async fn dropping_the_handle_stops_the_loop() {
    let gateway = ScriptedGateway::new(50_004, 60);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let handle = spawn_refresh_loop_via(
        MappingSpec::new(ForwardProtos::Udp, 47_004, 60),
        Arc::new(gateway.clone()),
        tx,
    );
    assert!(matches!(rx.recv().await, Some(NatPmpEvent::Mapped { .. })));

    drop(handle);
    tokio::time::sleep(Duration::from_secs(600)).await;

    assert_eq!(
        gateway.sent().len(),
        1,
        "no renewal may leave once the handle is gone, even with the receiver still alive"
    );
}

// A Both pair whose gateway changes between its legs starts the cycle over:
// the second leg would otherwise suggest the port the first got from the
// previous gateway, and the new one would hand it out again.
#[tokio::test(start_paused = true)]
async fn a_pair_whose_gateway_changed_between_its_legs_never_carries_the_old_port() {
    let gateway = ScriptedGateway::new(50_010, 60);
    *gateway.bump_epoch_after_first_grant.lock() = true;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let _handle = spawn_refresh_loop_via(
        MappingSpec::new(ForwardProtos::Both, 47_010, 60),
        Arc::new(gateway.clone()),
        tx,
    );
    let mapped = rx.recv().await;
    assert!(
        matches!(
            mapped,
            Some(NatPmpEvent::Mapped {
                external_port: 50_011,
                ..
            })
        ),
        "mapped on the new gateway: {mapped:?}"
    );

    let tcp_suggestions: Vec<u16> = gateway
        .sent()
        .iter()
        .filter_map(|s| match map_of(&s.datagram) {
            Request::Map {
                proto: MapProto::Tcp,
                suggested_external_port,
                ..
            } => Some(suggested_external_port),
            _ => None,
        })
        .collect();
    assert_eq!(
        tcp_suggestions,
        vec![50_011],
        "the TCP leg asks only for the port the new gateway granted"
    );
}
