//! On a transport that reuses one tuple per internal port (an in-tunnel
//! path), an answer can outlive its exchange, and two exchanges for one port
//! cannot overlap. The client must not take a stale answer for the current
//! request, and a release must not race the loop it stops.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::mpsc;
use warrenguard_natpmp_client::{
    BoxFuture, ForwardProtos, GatewayFlow, GatewayTransport, MappingSpec, NatPmpEvent,
    request_map_via, spawn_refresh_loop_via,
};
use warrenguard_natpmp_protocol::{
    MapProto, Request, Response, ResultCode, parse_request, serialize_response,
};

/// One tuple per port: a second flow for a port already open is refused,
/// answers queued for a port are read by whichever flow is open on it, and
/// the gateway can be told to stay silent.
#[derive(Clone, Default)]
struct SharedTuple {
    open: Arc<Mutex<HashSet<u16>>>,
    /// Answers already in the pipe for a port, read before any new one.
    stale: Arc<Mutex<VecDeque<Vec<u8>>>>,
    sent: Arc<Mutex<Vec<Request>>>,
    silent: Arc<Mutex<bool>>,
}

struct TupleFlow {
    tuple: SharedTuple,
    port: u16,
    pending: VecDeque<Vec<u8>>,
}

impl GatewayTransport for SharedTuple {
    fn open(&self, internal_port: u16) -> BoxFuture<'_, io::Result<Box<dyn GatewayFlow>>> {
        let opened = if self.open.lock().insert(internal_port) {
            let flow: Box<dyn GatewayFlow> = Box::new(TupleFlow {
                tuple: self.clone(),
                port: internal_port,
                pending: VecDeque::new(),
            });
            Ok(flow)
        } else {
            Err(io::ErrorKind::AddrInUse.into())
        };
        Box::pin(async move { opened })
    }
}

impl Drop for TupleFlow {
    fn drop(&mut self) {
        self.tuple.open.lock().remove(&self.port);
    }
}

impl GatewayFlow for TupleFlow {
    fn send<'a>(&'a mut self, datagram: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let Ok(request) = parse_request(datagram) else {
                return Ok(());
            };
            self.tuple.sent.lock().push(request);
            if *self.tuple.silent.lock() {
                return Ok(());
            }
            if let Request::Map {
                proto,
                internal_port,
                lifetime_secs,
                ..
            } = request
            {
                self.pending.push_back(serialize_response(&Response::Map {
                    proto,
                    result_code: ResultCode::Success,
                    epoch_secs: 9,
                    internal_port,
                    external_port: if lifetime_secs == 0 { 0 } else { 50_500 },
                    lifetime_secs,
                    rate_limit: None,
                }));
            }
            Ok(())
        })
    }

    fn recv<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let next = self
                .tuple
                .stale
                .lock()
                .pop_front()
                .or_else(|| self.pending.pop_front());
            match next {
                Some(answer) => {
                    buf[..answer.len()].copy_from_slice(&answer);
                    Ok(answer.len())
                }
                None => std::future::pending().await,
            }
        })
    }
}

fn answer(proto: MapProto, internal_port: u16, external_port: u16, lifetime_secs: u32) -> Vec<u8> {
    serialize_response(&Response::Map {
        proto,
        result_code: ResultCode::Success,
        epoch_secs: 9,
        internal_port,
        external_port,
        lifetime_secs,
        rate_limit: None,
    })
}

#[tokio::test(start_paused = true)]
async fn a_late_answer_to_an_earlier_exchange_never_completes_the_current_one() {
    let tuple = SharedTuple::default();
    // Still in the pipe: the delete of the previous lease, an answer for
    // another port, and one for the other protocol.
    tuple.stale.lock().extend([
        answer(MapProto::Udp, 47_001, 0, 0),
        answer(MapProto::Udp, 47_999, 51_000, 600),
        answer(MapProto::Tcp, 47_001, 52_000, 600),
    ]);

    let mapping = request_map_via(&tuple, MapProto::Udp, 47_001, 0, 600, 1, None)
        .await
        .expect("the real answer still arrives within the single attempt");

    assert_eq!(
        (mapping.external_port, mapping.lifetime_secs),
        (50_500, 600),
        "a stale delete, another port's or another protocol's answer must be skipped"
    );
    assert_eq!(
        tuple.sent.lock().len(),
        1,
        "skipping stale answers must not consume an attempt"
    );
}

#[tokio::test(start_paused = true)]
async fn a_delete_is_completed_by_its_own_zero_lifetime_answer() {
    let tuple = SharedTuple::default();
    let deleted = request_map_via(&tuple, MapProto::Udp, 47_001, 0, 0, 1, None)
        .await
        .expect("a delete is answered with lifetime 0");
    assert_eq!(deleted.lifetime_secs, 0);
}

#[tokio::test(start_paused = true)]
async fn a_release_waits_for_the_stopped_loop_to_let_go_of_the_port() {
    let tuple = SharedTuple::default();
    *tuple.silent.lock() = true;
    let (tx, _rx) = mpsc::unbounded_channel::<NatPmpEvent>();
    let mut handle = spawn_refresh_loop_via(
        MappingSpec::new(ForwardProtos::Udp, 47_001, 600),
        Arc::new(tuple.clone()),
        tx,
    );
    // The loop is now waiting on its unanswered request, holding the port.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(tuple.open.lock().contains(&47_001));

    handle.release().await;

    let deletes = tuple
        .sent
        .lock()
        .iter()
        .filter(|r| {
            matches!(
                r,
                Request::Map {
                    lifetime_secs: 0,
                    ..
                }
            )
        })
        .count();
    // Two: this gateway never answers, so the delete is sent again once.
    assert_eq!(
        deletes, 2,
        "the delete must wait for the loop's exchange to end, not fail on the busy port"
    );
}

#[tokio::test(start_paused = true)]
async fn an_external_address_answer_in_the_pipe_is_skipped_too() {
    let tuple = SharedTuple::default();
    tuple
        .stale
        .lock()
        .push_back(serialize_response(&Response::ExternalAddress {
            result_code: ResultCode::Success,
            epoch_secs: 9,
            external_ip: std::net::Ipv4Addr::new(203, 0, 113, 9),
        }));

    let mapping = request_map_via(&tuple, MapProto::Udp, 47_001, 0, 600, 1, None)
        .await
        .expect("the Map's own answer still arrives");

    assert_eq!(mapping.external_port, 50_500);
}
