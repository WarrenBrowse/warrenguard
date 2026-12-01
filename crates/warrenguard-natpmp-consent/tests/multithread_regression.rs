//! The consent path under a multi-thread runtime, against the engine's real
//! NAT-PMP server and its real accept loop, while host traffic of every size
//! crosses the decorator in both directions, batched and not.
//!
//! The far side relays the injected request to the server from a loopback
//! socket bound on the mapped port itself, so the server sees exactly the
//! source port the tunnel would carry, and the backend can check consent the
//! way an exit does (`requester port == internal port`).

mod common;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use warrenguard_natpmp_consent::{
    ConsentConfig, ConsentMapper, ConsentPath, MapperParts, TunnelSession,
};
use warrenguard_natpmp_server::server::Server;
use warrenguard_natpmp_server::stub_backend::StubBackend;
use warrenguard_natpmp_server::{Allocation, NatPmpError, PortForwardingBackend, Proto};
use warrenguard_transport_core::{FakeTun, PacketDevice};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SIZES: [usize; 10] = [20, 28, 29, 100, 576, 1200, 1280, 1500, 9000, 65_535];
const ROUNDS: usize = 40;

/// The stub backend, plus what an exit reads to decide consent.
struct ConsentRecordingBackend {
    stub: StubBackend,
    consents: Mutex<Vec<bool>>,
}

impl PortForwardingBackend for ConsentRecordingBackend {
    fn allocate(
        &self,
        client_ip: Ipv4Addr,
        proto: Proto,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: Duration,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        self.stub.allocate(
            client_ip,
            proto,
            internal_port,
            suggested_external_port,
            lifetime,
        )
    }

    fn allocate_from(
        &self,
        requester: SocketAddrV4,
        proto: Proto,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: Duration,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        self.consents
            .lock()
            .push(proto == Proto::Udp && requester.port() == internal_port);
        self.stub.allocate(
            *requester.ip(),
            proto,
            internal_port,
            suggested_external_port,
            lifetime,
        )
    }

    fn release(&self, alloc: &Allocation) -> impl Future<Output = Result<(), NatPmpError>> + Send {
        self.stub.release(alloc)
    }

    fn release_by_client(
        &self,
        client_ip: Ipv4Addr,
        internal_port: u16,
        proto: Proto,
    ) -> impl Future<Output = Result<bool, NatPmpError>> + Send {
        self.stub.release_by_client(client_ip, internal_port, proto)
    }

    fn rate_limit_status(
        &self,
        client_ip: Ipv4Addr,
    ) -> warrenguard_natpmp_server::protocol::RateLimitInfo {
        self.stub.rate_limit_status(client_ip)
    }

    fn restore(&self, entries: Vec<Allocation>) -> impl Future<Output = Vec<Allocation>> + Send {
        self.stub.restore(entries)
    }
}

/// A datagram of `size` bytes in total (an IPv4 header alone below 28).
fn sized(src: SocketAddrV4, dst: SocketAddrV4, size: usize, tag: u8) -> Vec<u8> {
    if size < 28 {
        let mut p = udp(src, dst, &[]);
        p.truncate(size);
        p[9] = 6;
        return p;
    }
    udp(src, dst, &vec![tag; size - 28])
}

fn tally(packets: impl IntoIterator<Item = Vec<u8>>) -> BTreeMap<Vec<u8>, usize> {
    let mut counts = BTreeMap::new();
    for p in packets {
        *counts.entry(p).or_insert(0) += 1;
    }
    counts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_traffic_of_every_size_crosses_untouched_while_a_real_server_grants_a_consenting_mapping()
 {
    let backend = Arc::new(ConsentRecordingBackend {
        stub: StubBackend::new(),
        consents: Mutex::default(),
    });
    let server = Server::bind_with_filter(
        SocketAddr::from((LOOPBACK, 0)),
        Arc::clone(&backend),
        Ipv4Addr::new(203, 0, 113, 9),
        Arc::new(|_| true),
    )
    .await
    .expect("bind the NAT-PMP server");
    let server_addr = server.local_addr().expect("server address");
    tokio::spawn(server.run());

    // The relay's port IS the mapped port: the application's socket.
    let relay = Arc::new(UdpSocket::bind((LOOPBACK, 0)).await.expect("bind relay"));
    let mapped_port = relay.local_addr().expect("relay address").port();
    let app = SocketAddrV4::new(LOOPBACK, mapped_port);
    let peer = SocketAddrV4::new(PEER, 443);

    let (path, observations) = ConsentPath::new();
    path.session_up(TunnelSession::new(LOOPBACK, GATEWAY, 16));
    path.set_observing(true);
    let tun = FakeTun::new();
    let device = Arc::new(path.wrap(tun.clone()));
    let MapperParts {
        mapper,
        handle: _handle,
        leases,
        refusals,
        ..
    } = ConsentMapper::new(
        ConsentConfig::default()
            .with_max_leases(1)
            .with_lifetime_secs(600),
        &path,
        observations,
        TableAuthorizer::allowing(&[mapped_port]),
        Budget::new(5),
    )
    .expect("a valid configuration");
    let mut events = EventStream::new(leases, refusals);
    tokio::spawn(mapper.run());

    // The far side of the uplink: batched reads, requests relayed from the
    // mapped port, everything else kept.
    let host_uplink = Arc::new(Mutex::new(Vec::new()));
    let wrong_source = Arc::new(Mutex::new(0usize));
    {
        let device = Arc::clone(&device);
        let relay = Arc::clone(&relay);
        let host_uplink = Arc::clone(&host_uplink);
        let wrong_source = Arc::clone(&wrong_source);
        tokio::spawn(async move {
            // The pump's own read: `recv_batch_into` into pre-allocated
            // buffers, then a `try_recv` drain (warrenguard-pump
            // `pump_tun_to_quic`).
            let mut bufs: Vec<Vec<u8>> = (0..64).map(|_| Vec::with_capacity(2048)).collect();
            loop {
                let Ok(n) = device.recv_batch_into(&mut bufs).await else {
                    return;
                };
                let mut read: Vec<Vec<u8>> = bufs[..n].to_vec();
                for _ in 0..63 {
                    match device.try_recv() {
                        Ok(Some(packet)) => read.push(packet),
                        Ok(None) | Err(_) => break,
                    }
                }
                for packet in read {
                    match parse_udp(&packet) {
                        Some((source, dest, payload)) if dest == gateway_natpmp() => {
                            if source != app {
                                *wrong_source.lock() += 1;
                            }
                            let _ = relay.send_to(&payload, server_addr).await;
                        }
                        _ => host_uplink.lock().push(packet),
                    }
                }
            }
        });
    }
    // The far side of the downlink: the server's answers, in batches.
    {
        let device = Arc::clone(&device);
        let relay = Arc::clone(&relay);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            while let Ok((n, _)) = relay.recv_from(&mut buf).await {
                let reply = udp(gateway_natpmp(), app, &buf[..n]);
                let mut batch = vec![bytes::Bytes::from(reply)];
                if device.send_batch_bytes(&mut batch).await.is_err() {
                    return;
                }
            }
        });
    }

    // Host traffic, both ways, every size, concurrently with the exchange.
    let mut expected_down = Vec::new();
    let mut expected_up = Vec::new();
    let mut downlink_tasks = Vec::new();
    for round in 0..ROUNDS {
        let tag = u8::try_from(round % 251).unwrap_or(0);
        for &size in &SIZES {
            let up = sized(app, peer, size, tag);
            expected_up.push(up.clone());
            tun.inject_inbound(up);
        }
        let mut down: Vec<Vec<u8>> = SIZES.iter().map(|&s| sized(peer, app, s, tag)).collect();
        // The gateway's port, to the mapped port's neighbours: never ours.
        down.push(udp(
            gateway_natpmp(),
            SocketAddrV4::new(LOOPBACK, mapped_port.wrapping_add(1)),
            b"other",
        ));
        expected_down.extend(down.iter().cloned());
        let device = Arc::clone(&device);
        downlink_tasks.push(tokio::spawn(async move {
            if round % 2 == 0 {
                for p in &down {
                    device.send(p).await.expect("send");
                }
            } else {
                let mut batch = down;
                device.send_batch(&mut batch).await.expect("send_batch");
            }
        }));
    }
    for task in downlink_tasks {
        task.await.expect("downlink task");
    }

    let mapped = tokio::time::timeout(Duration::from_secs(20), events.recv())
        .await
        .expect("a mapping within 20 s")
        .expect("mapper running");
    let ConsentEvent::Mapped { external_port, .. } = mapped else {
        panic!("expected a mapping, got {mapped:?}");
    };
    assert!(external_port >= 49_152, "a real allocator grant");
    assert_eq!(
        *backend.consents.lock(),
        vec![true],
        "the real server must have seen the request from the mapped port: that is consent"
    );
    assert_eq!(*wrong_source.lock(), 0);

    assert!(
        eventually(Duration::from_secs(20), || host_uplink.lock().len()
            == expected_up.len())
        .await,
        "every host uplink packet must cross"
    );
    assert_eq!(
        tally(host_uplink.lock().drain(..)),
        tally(expected_up),
        "uplink: byte-identical, nothing lost, nothing added"
    );
    assert_eq!(
        tally(tun.take_outbound()),
        tally(expected_down),
        "downlink: every host packet byte-identical, and no answer to our own request"
    );
}
