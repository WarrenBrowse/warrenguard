//! Per-packet cost of the consent path on the tunnel datapath.
//!
//! Every uplink packet goes through the observer hook and every downlink
//! packet through the answer hook. With the feature off each must cost one
//! atomic load; with it on, a constant amount of header reading plus one
//! `fetch_or` (uplink) or one map lookup under a short lock (downlink, only
//! while an exchange is in flight).

use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddrV4};

use criterion::{Criterion, criterion_group, criterion_main};
use warrenguard_natpmp_consent::{ConsentPath, TunnelSession};

const TUNNEL_IP: Ipv4Addr = Ipv4Addr::new(10, 66, 3, 7);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

fn udp(src: SocketAddrV4, dst: SocketAddrV4, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len.max(28)];
    p[0] = 0x45;
    let total = u16::try_from(p.len()).unwrap_or(u16::MAX);
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[9] = 17;
    p[12..16].copy_from_slice(&src.ip().octets());
    p[16..20].copy_from_slice(&dst.ip().octets());
    p[20..22].copy_from_slice(&src.port().to_be_bytes());
    p[22..24].copy_from_slice(&dst.port().to_be_bytes());
    p[24..26].copy_from_slice(&(total - 20).to_be_bytes());
    p
}

fn session() -> TunnelSession {
    TunnelSession::new(TUNNEL_IP, GATEWAY, 16)
}

fn uplink(c: &mut Criterion) {
    let mut g = c.benchmark_group("consent_uplink");
    let packet = udp(
        SocketAddrV4::new(TUNNEL_IP, 47_001),
        SocketAddrV4::new(PEER, 443),
        1400,
    );

    g.bench_function("feature_off", |b| {
        let (path, _obs) = ConsentPath::new();
        b.iter(|| path.bench_uplink(black_box(&packet)));
    });
    // The steady state with the feature on: a socket already reported.
    g.bench_function("observing_known_port", |b| {
        let (path, _obs) = ConsentPath::new();
        path.session_up(session());
        path.set_observing(true);
        path.bench_uplink(&packet);
        b.iter(|| path.bench_uplink(black_box(&packet)));
    });
    // The worst case on: every packet a new port and a full report queue,
    // so the report is attempted, dropped and the port forgotten again.
    g.bench_function("observing_new_port_queue_full", |b| {
        let (path, _obs) = ConsentPath::new();
        path.session_up(session());
        path.set_observing(true);
        for port in 1..=u16::try_from(ConsentPath::OBSERVATION_CAPACITY).unwrap_or(64) {
            path.bench_uplink(&udp(
                SocketAddrV4::new(TUNNEL_IP, port),
                SocketAddrV4::new(PEER, 443),
                64,
            ));
        }
        b.iter(|| path.bench_uplink(black_box(&packet)));
    });
    g.finish();
}

fn downlink(c: &mut Criterion) {
    let mut g = c.benchmark_group("consent_downlink");
    let host_packet = udp(
        SocketAddrV4::new(PEER, 443),
        SocketAddrV4::new(TUNNEL_IP, 47_001),
        1400,
    );
    let other_answer = udp(
        SocketAddrV4::new(GATEWAY, 5351),
        SocketAddrV4::new(TUNNEL_IP, 47_002),
        28 + 16,
    );

    g.bench_function("feature_off", |b| {
        let (path, _obs) = ConsentPath::new();
        b.iter(|| path.bench_downlink(black_box(&host_packet)));
    });
    g.bench_function("on_nothing_in_flight", |b| {
        let (path, _obs) = ConsentPath::new();
        path.session_up(session());
        b.iter(|| path.bench_downlink(black_box(&host_packet)));
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap_or_else(|e| panic!("bench runtime: {e}"));
    g.bench_function("on_exchange_in_flight_host_packet", |b| {
        let (path, _obs) = ConsentPath::new();
        path.session_up(session());
        let transport = path.transport();
        let _flow = runtime
            .block_on(transport.open(47_001))
            .unwrap_or_else(|e| panic!("open: {e}"));
        b.iter(|| path.bench_downlink(black_box(&host_packet)));
    });
    g.bench_function("on_exchange_in_flight_other_port_answer", |b| {
        let (path, _obs) = ConsentPath::new();
        path.session_up(session());
        let transport = path.transport();
        let _flow = runtime
            .block_on(transport.open(47_001))
            .unwrap_or_else(|e| panic!("open: {e}"));
        b.iter(|| path.bench_downlink(black_box(&other_answer)));
    });
    g.finish();
}

/// The pump's own uplink read through the decorator, against the bare
/// device: what a session costs per packet on the read path itself.
fn device_read(c: &mut Criterion) {
    use warrenguard_transport_core::{FakeTun, PacketDevice};
    let mut g = c.benchmark_group("consent_device_recv_batch_into");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap_or_else(|e| panic!("bench runtime: {e}"));
    let packet = udp(
        SocketAddrV4::new(TUNNEL_IP, 47_001),
        SocketAddrV4::new(PEER, 443),
        1400,
    );
    let mut run = |name: &str, up: Option<bool>| {
        g.bench_function(name, |b| {
            let tun = FakeTun::new();
            let (path, _obs) = ConsentPath::new();
            if up.is_some() {
                path.session_up(session());
                path.set_observing(up == Some(true));
                path.bench_uplink(&packet);
            }
            let device = path.wrap(tun.clone());
            let mut bufs = vec![Vec::with_capacity(2048)];
            b.iter_custom(|iters| {
                runtime.block_on(async {
                    let start = std::time::Instant::now();
                    for _ in 0..iters {
                        tun.inject_inbound(packet.clone());
                        let n = device
                            .recv_batch_into(&mut bufs)
                            .await
                            .unwrap_or_else(|e| panic!("recv: {e}"));
                        black_box(n);
                    }
                    start.elapsed()
                })
            });
        });
    };
    run("no_session", None);
    run("session_up", Some(false));
    run("session_up_observing", Some(true));
    g.finish();
}

criterion_group!(benches, uplink, downlink, device_read);
criterion_main!(benches);
