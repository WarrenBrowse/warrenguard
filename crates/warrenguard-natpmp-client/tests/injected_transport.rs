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
    request_map_via, spawn_refresh_loop_via,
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

// A delete lost on its way is sent again inside the release budget: the
// mapping otherwise stays up to its whole lifetime while the tunnel lives.
#[tokio::test(start_paused = true)]
async fn a_lost_delete_is_sent_again_within_the_release_budget() {
    let gateway = ScriptedGateway::new(50_012, 60);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut handle = spawn_refresh_loop_via(
        MappingSpec::new(ForwardProtos::Udp, 47_012, 60),
        Arc::new(gateway.clone()),
        tx,
    );
    assert!(matches!(rx.recv().await, Some(NatPmpEvent::Mapped { .. })));

    *gateway.drop_first.lock() = 1;
    let started = tokio::time::Instant::now();
    handle.release().await;

    let deletes = gateway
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
        .count();
    assert_eq!(deletes, 2, "the first delete was lost, the second answered");
    assert!(started.elapsed() <= warrenguard_natpmp_client::RELEASE_BUDGET);
}
